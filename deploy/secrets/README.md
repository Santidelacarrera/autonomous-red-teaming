# Mounted secrets (local only)

This directory is git-ignored. Create one file per secret name for the
production-like Docker Compose stack, split by who may read them: `app/` is mounted
into the api and worker, `owner/` only into the one-shot `migrate` service (the
schema owner's DSN must never reach a long-running container):

```bash
mkdir -p app owner
openssl rand -hex 32 > app/ART_SIM_APPROVAL_SECRET
printf 'postgresql://artsim_app:<password>@postgres:5432/artsim' > app/ART_DATABASE_DSN
printf 'redis://redis:6379/1' > app/ART_BROKER_CREDENTIAL
printf 'postgresql://artsim:artsim@postgres:5432/artsim' > owner/ART_DATABASE_MIGRATION_DSN
```

Never commit real secrets. In Kubernetes these come from a projected Secret volume
(the chart projects only the keys each pod needs, `items:`).
