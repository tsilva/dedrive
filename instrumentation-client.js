import * as Sentry from "@sentry/nextjs";
import { initializeErrorMonitoring } from "./sentry-error-monitoring";

initializeErrorMonitoring(process.env.NEXT_PUBLIC_SENTRY_DSN, "production");

export const onRouterTransitionStart = Sentry.captureRouterTransitionStart;
