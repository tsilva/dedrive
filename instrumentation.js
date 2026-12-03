import { captureRequestError } from "@sentry/nextjs";

export async function register() {
  const { initializeErrorMonitoring } = await import("./sentry-error-monitoring");
  initializeErrorMonitoring(
    process.env.SENTRY_DSN ?? process.env.NEXT_PUBLIC_SENTRY_DSN,
    process.env.VERCEL_ENV ?? process.env.NODE_ENV ?? "development",
  );
}

export const onRequestError = captureRequestError;
