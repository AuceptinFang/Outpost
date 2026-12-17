import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [tailwindcss()],
  server: {
    host: "127.0.0.1",
    // Keep the browser's Host so the server's same-origin check passes.
    proxy: {
      "/api": { target: "http://127.0.0.1:8700", changeOrigin: false },
      "/auth": { target: "http://127.0.0.1:8700", changeOrigin: false },
    },
  },
});
