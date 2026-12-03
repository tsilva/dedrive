import * as Sentry from "@sentry/nextjs";

export function initializeErrorMonitoring(dsn, environment) {
  if (!dsn) return;

  Sentry.init({
    dsn,
    environment,
    tracesSampleRate: 0,
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      graphQL: { document: false, variables: false },
      genAI: { inputs: false, outputs: false },
      databaseQueryData: false,
    },
  });
}
