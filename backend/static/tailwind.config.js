/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["C:/Users/User/Desktop/CipherGateway/backend/static/index.html"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      colors: {
        pine: {
          950: '#051F20',
          900: '#0B2B26',
          800: '#163832',
          700: '#235347',
          300: '#8EB69B',
          100: '#DAF1DE',
        }
      }
    },
  },
  plugins: [],
}
