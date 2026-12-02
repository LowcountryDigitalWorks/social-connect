// Deployable source candidate ONLY. No host, routing, credentials or provider operations.
import {createStagingRuntime} from './staging-worker.mjs';
import assets from './staging-assets.mjs';
export default createStagingRuntime({assets});
