// Source-only hierarchy runtime qualification; excluded from accepted Worker bundle.
import './hierarchy-runtime/dev26_store.test.mjs';
import './hierarchy-runtime/dev27_admin.test.mjs';
import './hierarchy-runtime/dev28_http.test.mjs';
import './hierarchy-runtime/dev29_identity.test.mjs';
import './hierarchy-runtime/dev30_read.test.mjs';
import './hierarchy-runtime/dev31_runtime.test.mjs';
import './hierarchy-runtime/dev33_contract.test.mjs';
import './hierarchy-runtime/dev37_hierarchy_coverage.test.mjs';

import {test} from 'node:test';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
test('deterministic successor embedded assets',()=>{
  execFileSync(process.execPath,[fileURLToPath(new URL('./hierarchy-runtime/dev31_build_assets.mjs',import.meta.url)),'--check'],{stdio:'pipe'});
});
