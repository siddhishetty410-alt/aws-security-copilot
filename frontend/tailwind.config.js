/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        navy: {
          900: '#0a0e1a',
          800: '#0d1226',
          700: '#111827',
          600: '#1a2235',
          500: '#1e2a3d',
          400: '#243049',
        },
        cyber: {
          blue: '#00d4ff',
          cyan: '#00f5d4',
          green: '#00ff88',
          purple: '#6366f1',
          red: '#ff4757',
          orange: '#ff7675',
          yellow: '#ffd32a',
        }
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      }
    },
  },
  plugins: [],
}
