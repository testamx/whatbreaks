import { readFileSync } from "node:fs";

export const REPO = "testamx/whatbreaks";
export const REPO_URL = `https://github.com/${REPO}`;
/** Read from package.json so `--version` and the User-Agent never drift from the published version. */
export const VERSION: string = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
