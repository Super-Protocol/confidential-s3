import { BucketModes } from '../components/bucket-modes';

export default function Home() {
  return (
    <main className="mx-auto flex min-h-svh w-full max-w-5xl flex-col gap-8 px-6 py-16">
      <header className="flex flex-col gap-2">
        <h1 className="font-semibold text-3xl tracking-tight">Confidential S3</h1>
        <p className="max-w-2xl text-muted-foreground">
          S3-compatible object storage running inside a confidential environment. The console lands screen by screen;
          this is the shell it hangs off.
        </p>
      </header>
      <BucketModes />
    </main>
  );
}
