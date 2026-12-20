import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // presets import ../samples/*.yaml and ../template.yaml as raw text
  server: { fs: { allow: [".."] } },
  build: { target: "es2022", sourcemap: false },
});
