import { describe, expect, it } from "vitest";
import { NAV_ITEMS } from "@/lib/nav";
import { commandFilter } from "./CommandMenu";

const THEME_KEYWORDS = ["theme", "appearance", "dark", "light", "mode"];

describe("commandFilter", () => {
  it.each(["theme", "dark", "light"])("ranks the theme action and no page for %s", (word) => {
    expect(commandFilter("Switch to dark theme", word, THEME_KEYWORDS)).toBeGreaterThan(0);
    for (const item of NAV_ITEMS) {
      expect(commandFilter(item.label, word, item.keywords)).toBe(0);
    }
  });

  it("still finds pages by name, group word and keyword", () => {
    expect(commandFilter("Hybrid TLS lab", "hybrid tls")).toBeGreaterThan(0);
    expect(commandFilter("File encryption", "file")).toBe(1);
    expect(commandFilter("Settings", "prefer", ["Resources", "preferences"])).toBeGreaterThan(0);
    expect(commandFilter("Dashboard", "xyz")).toBe(0);
  });
});
