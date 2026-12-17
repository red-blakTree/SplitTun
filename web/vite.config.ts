import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vite';

// splitun-web 从根路径提供静态文件，因此资源引用使用绝对根路径（base = "/"）。
export default defineConfig({
  base: '/',
  plugins: [svelte()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
  },
});
