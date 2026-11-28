/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ["class"],
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    container: {
      center: true,
      padding: "2rem",
      screens: {
        "2xl": "1400px",
      },
    },
    extend: {
      colors: {
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        primary: {
          DEFAULT: "hsl(var(--primary))",
          foreground: "hsl(var(--primary-foreground))",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary))",
          foreground: "hsl(var(--secondary-foreground))",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive))",
          foreground: "hsl(var(--destructive-foreground))",
        },
        muted: {
          DEFAULT: "hsl(var(--muted))",
          foreground: "hsl(var(--muted-foreground))",
        },
        accent: {
          DEFAULT: "hsl(var(--accent))",
          foreground: "hsl(var(--accent-foreground))",
        },
        popover: {
          DEFAULT: "hsl(var(--popover))",
          foreground: "hsl(var(--popover-foreground))",
        },
        card: {
          DEFAULT: "hsl(var(--card))",
          foreground: "hsl(var(--card-foreground))",
        },

        // Section 5: Public Cyber Identity Tokens
        cyber: {
          bg: "#050807",
          "bg-alt": "#0A100D",
          surface: "#0C1410",
          neon: "#39FF88",
          "neon-glow": "rgba(57, 255, 136, 0.25)",
          green: "#16C96A",
          text: "#F4F7F5",
          "text-dim": "#9AA8A0",
          "text-muted": "#64736A",
          border: "rgba(22, 201, 106, 0.2)",
          "border-bright": "rgba(57, 255, 136, 0.45)",
        },

        // Section 5: Authenticated Dashboard Console Tokens
        console: {
          bg: "#FAFAFA",
          surface: "#FFFFFF",
          text: "#171717",
          "text-secondary": "#737373",
          border: "#E8E8E8",
          "nav-active": "#F1F1F1",
          accent: "#16A765",
        },

        // Risk telemetry colors
        risk: {
          low: {
            DEFAULT: "#16A765",
            surface: "#EBFDF3",
            foreground: "#0F7A48",
            border: "#A7F3D0",
          },
          medium: {
            DEFAULT: "#F59E0B",
            surface: "#FEF3C7",
            foreground: "#92400E",
            border: "#FDE68A",
          },
          high: {
            DEFAULT: "#F97316",
            surface: "#FFEDD5",
            foreground: "#9A3412",
            border: "#FED7AA",
          },
          critical: {
            DEFAULT: "#EF4444",
            surface: "#FEE2E2",
            foreground: "#991B1B",
            border: "#FECACA",
          },
        },
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 2px)",
        sm: "calc(var(--radius) - 4px)",
      },
      keyframes: {
        "accordion-down": {
          from: { height: "0" },
          to: { height: "var(--radix-accordion-content-height)" },
        },
        "accordion-up": {
          from: { height: "var(--radix-accordion-content-height)" },
          to: { height: "0" },
        },
        "cursor-blink": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0" },
        },
        "scanline-vertical": {
          "0%": { transform: "translateY(-100%)" },
          "100%": { transform: "translateY(1000%)" },
        },
        "beam-scan": {
          "0%": { top: "0%", opacity: "0.2" },
          "50%": { opacity: "1" },
          "100%": { top: "100%", opacity: "0.2" },
        },
        "wave-drift-1": {
          "0%": { transform: "translateX(0)" },
          "50%": { transform: "translateX(-25%)" },
          "100%": { transform: "translateX(0)" },
        },
        "wave-drift-2": {
          "0%": { transform: "translateX(0)" },
          "50%": { transform: "translateX(20%)" },
          "100%": { transform: "translateX(0)" },
        },
        "wave-drift-3": {
          "0%": { transform: "translateX(0)" },
          "50%": { transform: "translateX(-15%)" },
          "100%": { transform: "translateX(0)" },
        },
      },
      animation: {
        "accordion-down": "accordion-down 0.2s ease-out",
        "accordion-up": "accordion-up 0.2s ease-out",
        "cursor-blink": "cursor-blink 0.8s ease-in-out infinite",
        "scanline-vertical": "scanline-vertical 8s linear infinite",
        "beam-scan": "beam-scan 3.5s ease-in-out infinite",
        "wave-drift-1": "wave-drift-1 18s ease-in-out infinite",
        "wave-drift-2": "wave-drift-2 14s ease-in-out infinite",
        "wave-drift-3": "wave-drift-3 10s ease-in-out infinite",
      },
    },
  },
  plugins: [require("tailwindcss-animate")],
};
