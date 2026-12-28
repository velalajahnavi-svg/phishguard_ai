/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#050b18',
          900: '#091224',
          850: '#0d1930',
          800: '#12223f',
          700: '#1b3158',
          600: '#274475',
        },
        cyber: {
          blue: '#3b82f6',
          electric: '#2563eb',
          cyan: '#06b6d4',
          glow: '#22d3ee',
        },
        risk: {
          safe: '#10b981',
          suspicious: '#f59e0b',
          phishing: '#ef4444',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        'cyber-sm': '0 0 12px rgba(6, 182, 212, 0.15)',
        'cyber-md': '0 0 24px rgba(59, 130, 246, 0.2)',
        'cyber-lg': '0 0 40px rgba(6, 182, 212, 0.18)',
      },
      animation: {
        'pulse-slow': 'pulse 3.5s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'scan-line': 'scanLine 2.4s ease-in-out infinite',
        'fade-in': 'fadeIn 0.35s ease-out',
      },
      keyframes: {
        scanLine: {
          '0%, 100%': { transform: 'translateY(0%)' },
          '50%': { transform: 'translateY(96%)' },
        },
        fadeIn: {
          '0%': { opacity: '0', transform: 'translateY(6px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
      },
    },
  },
  plugins: [],
};
