import { readFile } from 'node:fs/promises';
import { build } from 'esbuild';

const notices = await Promise.all(['react', 'react-dom', 'scheduler'].map(async packageName => {
  return (await readFile(new URL(`./node_modules/${packageName}/LICENSE`, import.meta.url), 'utf8')).trim();
}));

await build({
  entryPoints: ['ProxyPanel.jsx'],
  outfile: 'proxy.js',
  bundle: true,
  minify: true,
  jsx: 'automatic',
  target: 'es2022',
  legalComments: 'eof',
  banner: { js: '/*\n' + [...new Set(notices)].join('\n\n') + '\n*/' },
});
