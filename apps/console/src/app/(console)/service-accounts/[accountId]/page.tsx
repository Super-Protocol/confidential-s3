import { Badge } from '@confidential-router/ui/components/badge';
import { Button } from '@confidential-router/ui/components/button';
import { Power, Trash2 } from 'lucide-react';
import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { ConfirmAction } from '../../../../components/confirm-action';
import { PageHeader } from '../../../../components/page-header';
import { deleteAccountAction, setAccountEnabledAction } from '../../../../components/service-accounts/actions';
import { AttestedCredentialCard } from '../../../../components/service-accounts/attested-credential-card';
import { ConfinementCard } from '../../../../components/service-accounts/confinement-card';
import { GrantsEditor } from '../../../../components/service-accounts/grants-editor';
import { RotateKeyButton } from '../../../../components/service-accounts/rotate-key-button';
import { ApiError, api, requireSession } from '../../../../lib/api';
import { defaultEvidenceSource } from '../../../../lib/deployment';
import { formatDate } from '../../../../lib/format';
import type { Bucket, ServiceAccount } from '../../../../lib/types';

type PageProps = { params: Promise<{ accountId: string }> };

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { accountId } = await params;
  try {
    const account = await api<ServiceAccount>(`/service-accounts/${accountId}`);
    return { title: account.name };
  } catch {
    return { title: 'Access key' };
  }
}

export default async function ServiceAccountPage({ params }: PageProps) {
  const { accountId } = await params;
  const session = await requireSession();

  let account: ServiceAccount;
  try {
    account = await api<ServiceAccount>(`/service-accounts/${accountId}`);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) notFound();
    throw error;
  }
  const buckets = await api<Bucket[]>('/buckets');

  return (
    <>
      <PageHeader
        title={account.name}
        description={
          <span className="flex flex-wrap items-center gap-2">
            {account.enabled ? <Badge variant="success">enabled</Badge> : <Badge variant="warning">disabled</Badge>}
            <span>Key issued {formatDate(account.keyIssuedAt)}.</span>
            {account.description ? <span>{account.description}</span> : null}
          </span>
        }
        action={
          <div className="flex flex-wrap items-center gap-2">
            <RotateKeyButton accountId={account.id} accountName={account.name} />
            <ConfirmAction
              action={setAccountEnabledAction}
              fields={{ accountId: account.id, enabled: String(!account.enabled) }}
              title={account.enabled ? `Disable ${account.name}?` : `Enable ${account.name}?`}
              description={
                account.enabled
                  ? 'A disabled key produces no policy rules at all, so every grant it holds stops working immediately. Enabling restores them.'
                  : 'Its grants take effect again as soon as the data plane’s cache expires.'
              }
              confirmLabel={account.enabled ? 'Disable' : 'Enable'}
              pendingLabel="Saving…"
              successMessage={account.enabled ? 'Access key disabled.' : 'Access key enabled.'}
              destructive={account.enabled}
              trigger={
                <Button variant="outline">
                  <Power aria-hidden="true" /> {account.enabled ? 'Disable' : 'Enable'}
                </Button>
              }
            />
            <ConfirmAction
              action={deleteAccountAction}
              fields={{ accountId: account.id, returnToList: 'yes' }}
              title={`Delete ${account.name}?`}
              description="The key stops working immediately and its grants go with it. Clients using it will start failing to authenticate."
              confirmLabel="Delete key"
              pendingLabel="Deleting…"
              successMessage="Access key deleted."
              trigger={
                <Button variant="ghost" size="icon" aria-label={`Delete ${account.name}`}>
                  <Trash2 className="size-4" aria-hidden="true" />
                </Button>
              }
            />
          </div>
        }
      />

      <div className="flex flex-col gap-6">
        <section className="flex flex-col gap-3">
          <h2 className="font-semibold text-sm">Bucket grants</h2>
          <GrantsEditor accountId={account.id} buckets={buckets} grants={account.grants} role={session.user.role} />
        </section>

        {/*
          The policy and the credential that satisfies it are halves of one decision:
          confining a key without minting an attested credential for it locks every
          caller out, and the reverse issues evidence nothing consults. They sit together
          so neither is done alone by accident.
        */}
        <section className="flex flex-col gap-3">
          <h2 className="font-semibold text-sm">Confinement</h2>
          <ConfinementCard accountId={account.id} confinement={account.confinement} />
          <AttestedCredentialCard
            accountId={account.id}
            defaultEvidenceSource={defaultEvidenceSource()}
            confined={account.confinement !== null}
          />
        </section>
      </div>
    </>
  );
}
