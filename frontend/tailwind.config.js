/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#080D18',
          secondary: '#101827',
          card: '#141F30',
          elevated: '#1A273A',
          border: '#1E293B',
          hover: '#243447',
          accent: '#38BDF8',
          accent2: '#8B5CF6',
          success: '#22C55E',
          warning: '#F59E0B',
          critical: '#EF4444',
          text: '#F8FAFC',
          muted: '#94A3B8',
          dim: '#64748B'
        }
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Consolas', 'Fira Code', 'monospace'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
      boxShadow: {
        'soc': '0 4px 20px -2px rgba(8, 13, 24, 0.7)',
        'soc-glow': '0 0 15px -3px rgba(56, 189, 248, 0.15)',
        'soc-critical': '0 0 15px -3px rgba(239, 68, 68, 0.25)',
      }
    },
  },
  plugins: [],
}
