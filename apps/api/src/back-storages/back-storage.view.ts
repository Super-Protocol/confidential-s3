import type { BackStorage } from '../db/entities';

/**
 * A registered backend as the API returns it.
 *
 * There is no field here for the credentials and no endpoint that reveals them: once
 * entered they are readable only by the gateway, out of the database (ADR-001 §7). The
 * console shows `accessKeyIdHint` so an admin can tell two registrations apart without
 * the API handing back a key it was given for the data plane's use.
 */
export type BackStorageView = {
  id: string;
  name: string;
  endpoint: string;
  region: string;
  forcePathStyle: boolean;
  accessKeyIdHint: string;
  createdAt: Date;
  updatedAt: Date;
};

export function toBackStorageView(storage: BackStorage, accessKeyId: string): BackStorageView {
  return {
    id: storage.id,
    name: storage.name,
    endpoint: storage.endpoint,
    region: storage.region,
    forcePathStyle: storage.forcePathStyle,
    accessKeyIdHint: hint(accessKeyId),
    createdAt: storage.createdAt,
    updatedAt: storage.updatedAt,
  };
}

/** Last four characters, the way a card number is shown. Short keys reveal nothing at all. */
function hint(accessKeyId: string): string {
  return accessKeyId.length <= 4 ? '••••' : `••••${accessKeyId.slice(-4)}`;
}
