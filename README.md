# godspeed-registry

The Godspeed package registry service: the server `godspeed publish` uploads to, and the signed trust metadata
`godspeed fetch` and a Godspeed machine's package manager (GodspeedOS 0.29.0 and later) verify before
keeping anything. A
Cloudflare Worker in front of R2. The design - and the reasons for each part of it - is
`docs/publishing-design.md` in [godspeed-cli](https://github.com/godspeedhq/godspeed-cli); the trust formats
are its `docs/trust-metadata.md`.

**Status: deployed and in use since 2026-10-16**, at `https://registry.godspeedhq.org`:
publishing, publisher signatures and the trust anchor. Not built yet: trusted publishing from CI (phase 2 of the design).

**Documentation: <https://godspeedhq.github.io/godspeed-registry/>**, generated from this repository by
`tools/docs/build.py`. After a change is on main, `bash tools/docs/publish.sh` rebuilds and publishes it.

## What it does

    POST /v1/packages/<publisher>/<name>/reservations              body: manifest.toml
    PUT  /v1/packages/<publisher>/<name>/<version>/uploads/<id>/<file>
    POST /v1/packages/<publisher>/<name>/<version>/uploads/<id>/finalise
    GET  /v1/whoami
    POST /v1/logout                                                revokes the token used
    POST /v1/trust/refresh                                         re-sign snapshot/timestamp if needed (idempotent)

    GET  /index/<publisher>/<name>.toml                            the package index (public)
    GET  /packages/<publisher>/<name>/<version>/<file>             a published file (public)
    GET  /trust/{root/<n>,namespaces,snapshot,timestamp}.{toml,sig} the trust metadata (public)

- **No one holds storage credentials.** The Worker holds the bucket binding; publishers hold a token.
- **Every byte is verified** with `godspeed-package`, the same crate the CLI and the native package manager
  use: the manifest on reservation, each file as it is uploaded, and every file again at finalisation.
- **Every release is signed** (`manifest.sig`) by a key the signed namespaces metadata lists as active for
  its namespace; checked on upload and again at finalisation.
- **Which keys may sign for whom is signed offline** (`tools/trust`) and uploaded; the Worker verifies the
  root chain and the namespaces signatures exactly as a client does, and cannot change either.
- **The Worker signs snapshot and timestamp** with its one online key: the snapshot rebuilt from the bucket's
  actual index files after each publish, the timestamp valid a day and re-signed every six hours by a cron.
- **Uploads in progress** live under `staging/` in the same bucket for now, at random, unlisted, unindexed
  keys swept within a day; they move to a private bucket before anyone else can publish.
- **One Durable Object per package** serialises reservation and finalisation, so two publishes of one
  version cannot both win; **one catalog object** alone signs snapshots and timestamps, so their versions
  only increase.
- **The index write is the commit point.** Before it, nothing is visible; published files are write-once.
- Errors are JSON, `{"error": "<code>", "message": "..."}`, with stable codes (`src/api.rs`).

Reading needs none of this, and is meant not to need the Worker either: once the bucket has its custom
domain, that domain serves `/index/`, `/packages/` and `/trust/` directly, so downloads - and their
verification - keep working when this Worker does not. **Until then the Worker serves the reads**, so a
Worker outage stops downloads as well as publishing.

## Layout

    src/lib.rs          routes, authentication and authorisation, upload checks, the read routes, the cron
    src/object.rs       the per-package Durable Object: reserve, stage, finalise
    src/trust.rs        reading the offline trust metadata; the catalog that signs snapshot and timestamp
    src/auth.rs         tokens (stored as SHA-256 only) and namespace membership, in D1
    src/keys.rs         where everything lives in the bucket
    migrations/         the D1 schema
    tools/trust/        godspeed-trust: the maintainer's OFFLINE tool for root and namespaces, and the
                        publish and refresh of a registry of your own (below)
    scripts/admin.mjs   publishers, token approvals and upload-trust (run by the admin and deploy workflows)
    scripts/smoke.sh    the protocol end to end against a running registry
    scripts/local-test.sh   all of it from nothing, locally
    scripts/cli-test.sh     the real `godspeed` CLI against it, locally
    scripts/trust-setup.sh  a local trust anchor, for the two tests above

It depends on `godspeed-package` by path (`../godspeed-cli/crates/godspeed-package`), so check the two
repositories out side by side, with `godspeed-cli` at the release CI uses (`CLI_REF` in
`.github/workflows/ci.yml`).

## A registry of your own, with no Worker

A Godspeed machine reads a registry as plain files over HTTPS, checking every one against signatures, so any
storage that serves a folder can hold one: a web server, Azure Blob Storage, S3, a NAS. What the server must
do, and how a machine is pointed at it, is GodspeedOS's `docs/self-hosted-registry.md`. `godspeed-trust`
makes and keeps the folder, `trust/`, `index/` and `packages/`, doing for it what the Worker does for the
official registry:

    godspeed-trust keygen keys/root.key            # and keys/namespaces.key, keys/online.key
    godspeed-trust root --dir reg/trust --expires <a year or more> --role root=1:<root> \
        --role namespaces=1:<namespaces> --role snapshot=1:<online> --role timestamp=1:<online>
    godspeed-trust sign reg/trust/root/1.toml --key keys/root.key
    godspeed-trust namespaces --dir reg/trust add <publisher> <their public key>
    godspeed-trust sign reg/trust/namespaces.toml --key keys/namespaces.key
    godspeed-trust publish --registry reg --key keys/online.key <name>-<version>.gsp ...
    godspeed-trust refresh --registry reg --key keys/online.key     # at least daily

- `publish` takes the package files `godspeed package --local` writes, checks each release as the Worker does
  at finalisation (every file against the manifest, the publisher's signature against a key the signed
  namespaces list as active), writes its files write-once and its index last, then refreshes. It checks every
  release, and that no published file would change, before writing anything.
- `refresh` rebuilds the snapshot from the index files on disk and re-signs it and the timestamp when they
  changed or near expiry, with the Worker's lifetimes (a timestamp lasts one day), then reads the folder back
  as a client does. Run it from any scheduler, then upload the folder with whatever the storage uses.
- The online key sits wherever `refresh` runs; the root and namespaces keys stay offline. Machines pin the
  SHA-256 of `reg/trust/root/1.toml`.

Never point `publish` or `refresh` at the official registry's bucket: its snapshot and timestamp are its
catalog's alone.

## Local development

    npm install          # pins wrangler; approves only esbuild's and workerd's install scripts
    rustup target add wasm32-unknown-unknown
    scripts/local-test.sh <package-dir> path/to/godspeed
    GODSPEED_OS=<GodspeedOS checkout> scripts/cli-test.sh path/to/godspeed

Both wipe `.wrangler/state`, give the local registry a trust anchor made with `godspeed-trust` (offline keys,
root 1, namespaces), put its online key in `.dev.vars`, and start `wrangler dev` with every binding local.
Nothing reaches Cloudflare.

- `local-test.sh` runs `scripts/smoke.sh`: from refused tokens and signatures to a concurrent
  reservation race and `godspeed fetch` verifying a release through the whole chain (and refusing a root not
  the one pinned).
- `cli-test.sh` drives the developer's side: from making a token and having its fingerprint
  approved, through an unlisted signing key, to publish,
  `fetch`, a key retired (its earlier release still verifies; it signs nothing new; a new key takes over), a
  key revoked (what it signed is refused), and logout.

## Deploying (maintainer)

Deploys run in GitHub Actions (`.github/workflows/deploy.yml`), so no maintainer needs Node or wrangler on
their own machine: only Rust, for `godspeed-trust`. Steps 1 to 7 were done for the official registry
before its first publish on 2026-10-16, and step 8 on 2026-12-31. Once, in order:

1. **Offline keys**, on a machine you trust and ideally keep offline:
   `cargo run -p godspeed-trust -- keygen root-1.key` (and root-2, root-3, the namespaces keys, and one online
   key). Back each up; keep the root keys apart from one another. `.gitignore` refuses `*.key`, and CI fails
   if one is ever committed.
2. **Root 1**: `godspeed-trust root --expires <a year or more> --role root=2:<k1>,<k2>,<k3> --role
   namespaces=... --role snapshot=1:<online> --role timestamp=1:<online>`, then `godspeed-trust sign
   trust/root/1.toml --key ...` with enough root keys. Publish root 1's SHA-256 somewhere independent of the
   registry, so clients can pin it (`godspeed fetch --trust-root`).
3. **Namespaces**: `godspeed-trust namespaces add <publisher> <their public key>` (they get it from
   `godspeed key generate`), then `sign` with the namespaces keys; `godspeed-trust verify`.
4. **Commit `trust/`** (the signed files only) in a pull request. CI verifies it as a client would; the deploy
   uploads it.
5. In Cloudflare: create the D1 database `godspeed-registry` and put its id in `wrangler.toml`; add a lifecycle
   rule to `godspeedos-packages` deleting objects under `staging/` after one day; make an API token with
   Workers Scripts, D1 and Workers R2 Storage edit rights on this account.
6. In this repository's settings, an environment `production` with secrets `CLOUDFLARE_API_TOKEN`,
   `CLOUDFLARE_ACCOUNT_ID` and `ONLINE_SIGNING_KEY` (the `secret` line of the online key file - the only key
   that ever leaves your machine, because the registry must hold it), and variables `REGISTRY_DEPLOY =
   enabled` and `REGISTRY_URL` (the address machines use).
7. Merge to `main`, or run the workflow by hand: it applies migrations, deploys, sets the online key, uploads
   `trust/` and has the registry re-sign its snapshot.
8. Give the Worker a custom domain in the dashboard (Workers & Pages, the Worker, Domains). The official one is
   `registry.godspeedhq.org`, since 2026-12-31. `wrangler.toml` keeps its `workers.dev` address off.

From then on, everything is a pull request or a button in the Actions tab:

- **A new publisher:** they run `godspeed login --registry <url>` and send you the fingerprint it prints, with
  their account name. Run the **admin** workflow: `add-publisher` (publisher, account), then `approve-token`
  (account, fingerprint, days). Their token was made on their machine and never reaches you - only its
  fingerprint does, and that is all the registry stores, so nothing secret appears in any log.
- **A key change:** `godspeed-trust namespaces add | retire | revoke`, `sign`, commit `trust/`, merge.
- **Revoking someone's tokens:** the admin workflow's `revoke-tokens`.

Re-sign `namespaces` before it expires (a year by default) and `root` before its expiry; publishing and
fetching stop when either lapses, rather than continuing on expired trust.
