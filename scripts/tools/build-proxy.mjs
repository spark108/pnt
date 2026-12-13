import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const proxy = new URL('../../web/proxy/', import.meta.url);
const { build } = createRequire(new URL('package.json', proxy))('esbuild');

const notices = await Promise.all(['react', 'react-dom', 'scheduler'].map(async packageName => {
  return (await readFile(new URL(`node_modules/${packageName}/LICENSE`, proxy), 'utf8')).trim();
}));

await build({
  absWorkingDir: fileURLToPath(proxy),
  entryPoints: ['ProxyPanel.jsx'],
  outfile: 'proxy.js',
  bundle: true,
  minify: true,
  jsx: 'automatic',
  target: 'es2022',
  legalComments: 'eof',
  banner: { js: '/*\n' + [...new Set(notices)].join('\n\n') + '\n*/' },
});
