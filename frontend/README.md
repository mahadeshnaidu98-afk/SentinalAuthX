# SentinelAuth X — Frontend Application

Modern adaptive authentication and security operations frontend built with React, TypeScript, Vite, Tailwind CSS, and shadcn/ui.

## Tech Stack
- **Framework**: React 18 with TypeScript (Strict mode enabled)
- **Bundler & Tooling**: Vite 6, PostCSS, Autoprefixer
- **Styling**: Tailwind CSS with shadcn/ui design tokens and CSS variables
- **Routing**: React Router DOM (v6) with public and protected layouts
- **Authentication**: Supabase JavaScript Client SDK (`@supabase/supabase-js`)
- **Server State**: TanStack React Query (`@tanstack/react-query`)
- **Form Management**: React Hook Form + Zod validation schemas
- **Data Visualization**: Recharts
- **Icons & Motion**: Lucide React & Motion (framer-motion)
- **Testing**: Vitest, React Testing Library, jsdom
- **Linting**: ESLint (v9 flat config compatible) + TypeScript ESLint

## Directory Structure
```
src/
├── app/
│   ├── App.tsx             # Root application component with layout/auth shell
│   ├── router.tsx          # Client-side router configuration & route guards
│   └── providers.tsx       # QueryClient, Auth, and Theme context providers
├── assets/                 # SVGs, brand badges, and static UI assets
├── components/
│   ├── ui/                 # Reusable shadcn/ui primitives (button, card, dialog, etc.)
│   ├── common/             # Shared display components (Logo, PageHeader, LoadingState, etc.)
│   ├── layout/             # Layout components (AppSidebar, AppHeader, DashboardLayout, etc.)
│   └── feedback/           # Notifications, status banners, alerts
├── features/
│   ├── landing/            # Public marketing / product introduction
│   ├── auth/               # Sign-in, sign-up, password recovery, callback
│   ├── dashboard/          # Security posture overview, KPIs, charts
│   ├── risk-events/        # Suspicious activities, risk score explanation
│   ├── login-activity/     # Geolocation & device login telemetry
│   ├── trusted-devices/    # Managed trusted hardware & session revocation
│   ├── security-policies/  # Policy rules & step-up triggers
│   ├── integrations/       # Webhooks, OIDC/SAML application connectors
│   └── settings/           # User security preferences & credentials
├── hooks/                  # Custom reusable hooks
├── lib/
│   ├── utils.ts            # Class merging (cn) and formatting helpers
│   ├── supabase.ts         # Initialized typed Supabase client & fallback guard
│   ├── query-client.ts     # TanStack Query client configuration
│   └── env.ts              # Validated environment variable schema
├── services/
│   ├── api/                # Typed HTTP client for FastAPI backend with Bearer token injection
│   └── auth/               # Supabase Auth interface implementation
├── mocks/                  # Typed development fixtures (isolated from production services)
├── types/                  # Domain contracts (auth, api, security models)
├── test/
│   └── setup.ts            # Vitest + React Testing Library setup
├── main.tsx                # React DOM entry point
└── index.css               # Design system tokens and global styling
```

## Setup & Running

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Environment configuration**:
   ```bash
   cp .env.example .env
   ```
   Set `VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY`, and `VITE_API_BASE_URL`.

3. **Development mode**:
   ```bash
   npm run dev
   ```

4. **Run tests**:
   ```bash
   npm run test
   ```

5. **Typecheck & Build**:
   ```bash
   npm run typecheck
   npm run build
   ```
