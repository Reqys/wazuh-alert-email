// Stores where the next run continues and which groups were emailed
// (mode: run once for all items). This node is only reached when every email
// of the run was sent, so a failed run is simply repeated by the next one.

const run = $('Group alerts').first().json;
const store = $getWorkflowStaticData('global');
if (run.state) {
  store.cursor = run.state.cursor;
  store.groups = run.state.groups;
}
return [{ json: { result: run.result, saved: Boolean(run.state), cursor: store.cursor ?? null } }];
