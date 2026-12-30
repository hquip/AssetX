// Start tsx inside the worker; inherited CLI loader flags are not sufficient
// for loading a TypeScript worker entry on Node 22.
import { register } from 'tsx/esm/api';
register();
await import('./databaseWorker.ts');
