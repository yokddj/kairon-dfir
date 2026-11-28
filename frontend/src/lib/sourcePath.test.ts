import { describe, expect, it } from "vitest";

import { displaySourcePath } from "./sourcePath";

describe("displaySourcePath", () => {
  it("shows a UAC file at the path it had on the system", () => {
    expect(displaySourcePath("_nested_0_uac-host-macos-20260101/[root]/private/var/log/system.log")).toBe("/private/var/log/system.log");
  });

  it("drops the folders of nested archives", () => {
    expect(displaySourcePath("_nested_0_outer/_nested_1_inner/C/Windows/System32/winevt/Logs/Security.evtx")).toBe("C/Windows/System32/winevt/Logs/Security.evtx");
  });

  it("leaves any other path as it is", () => {
    expect(displaySourcePath("C/Users/alice/NTUSER.DAT")).toBe("C/Users/alice/NTUSER.DAT");
  });
});
