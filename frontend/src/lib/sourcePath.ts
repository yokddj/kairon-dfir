/** The path as it was on the system: drops the extraction folders of nested archives
 * ("_nested_0_<archive>/") and keeps what follows UAC's "[root]/". */
export function displaySourcePath(value: string): string {
  let path = value.replace(/^(?:_nested_\d+_[^/]+\/)+/, "");
  const root = path.indexOf("[root]/");
  if (root >= 0) path = `/${path.slice(root + "[root]/".length)}`;
  return path;
}
