import { defineConfig } from "vite";

// Relative paths, so the build works at username.github.io/<any-repo-name>/
export default defineConfig({ base: "./" });
