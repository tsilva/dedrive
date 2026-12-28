# Production delivery

Successful main-push CI starts `.github/workflows/production-delivery.yml` through
`workflow_run`. The shared `production-ci-check.yml` verifies that the latest CI
for the exact commit succeeded. The pinned `vercel-fleet.yml`
rechecks CI and verifies the Vercel team, project, and linked GitHub repository
before staging. Forked, failed, stale, and superseded CI runs cannot deploy.

The project has no application runtime keys to sync. The pinned broker reads
only the deployment token from the isolated `dedrive-vercel-broker` Infisical
project (`prod`, root) through GitHub OIDC. The build receives only public
settings. Project verification leaves environment variables unchanged. The Sentry uploader retains its separate
Production credential route.

GitHub Actions builds and stages a prebuilt deployment from the verified
commit. Automatic Git deployments in Vercel are disabled. Use **Actions →
Production delivery → Run workflow → main** to retry after fixing a failure.
A run for a superseded commit must be replaced with a fresh run for the current
main commit. Select **stage_prebuilt** to verify staging before promotion.
Deployment tokens need rotation before they expire.

## Sentry release monitoring

The Production build supplies `NEXT_PUBLIC_SENTRY_DSN` from public Config. The shared workflow seals browser source maps, then uploads them to `tsilva/dedrive` under the exact deployment commit using the trusted Production job. Promotion requires Sentry to confirm the upload. The app build and Vercel runtime never receive the upload key.

## Documentation-only changes

CI still runs on `main`. Before automatic delivery, GitHub compares the candidate
with the previous successful automatic run. Changes confined to Markdown under
`docs/` and the root documentation files listed in the workflow skip deployment.
The check considers both names of a renamed file. Mixed changes, missing history,
divergent commits and comparisons of 300 or more files follow normal delivery.
Manual and secret-change dispatches still require successful CI and bypass this filter.

## Cloudflare delivery

The public page allowlist is `/`. Use a 24-hour Cloudflare
lifetime with browser revalidation only after enabling the shared cache contract.
Keep the authenticated /app routes, OAuth and Drive data outside shared caching. Preserve nonces on the secure app.

Keep local and initial builds on the origin. Only the registered publisher sets
`NEXT_R2=true` to serve immutable Next bundles from `https://assets-dedrive.tsilva.eu`.
Verify the staged release and every published object before promotion. After
promotion or rollback, purge only the application hostname and check the new
release marker, cache hits, asset URLs and private request bypasses.

PDF previews use the app origin so their module worker stays within the secure
app's worker policy. The dev and build commands copy the locked PDF.js worker
into `public/workers/` with the source SHA-256 in a `.js` filename for edge caching.
The browser still loads it as a module. Verify a cache hit and compare the source
before the Sentry debug ID appended by the release pipeline. Only the worker code is
public. PDF contents remain in the browser.

## Prebuilt server functions

The hosted build embeds the release ID from `VERCEL_DEPLOYMENT_ID`. Vercel
functions must start without `NEXT_DEPLOYMENT_ID` in the runtime environment.
The build checks the final server configuration and rejects an incorrect
release ID or runtime-only resolution. Verify that `/app` renders the sign-in
screen without shared caching after promotion and rollback. The cached
homepage alone cannot verify the dynamic application.

## Brand artwork

Keep the original brand PNGs in `image-assets/sources/` and their SHA-256 hashes in
`image-assets/provenance.json`. Verify those hashes before regenerating exports.
Keep only the browser exports and supporting metadata in `public/brand/`.
After deployment, check that Vercel Resources lists the generated icons and
social image and contains no PNGs under `/brand/sources/`.
