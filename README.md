# RentalHub API — Equipment Rental Platform (Server)

Express 5 + MongoDB REST API for RentalHub, an equipment rental marketplace.
The API stores equipment listings, bookings, favorites, and Stripe payment
records; verifies Better Auth JWTs for every private route; and enforces role
permissions for customers, owners, and admins.

Companion repository: [`rentalhub-client`](../rentalhub-client) (Next.js 16
App Router frontend).

## Live links

| Resource | URL |
| --- | --- |
| API base URL | https://rentalhub-server.vercel.app |
| Live site | https://rentalhub-client.vercel.app |
| Client repository | https://github.com/jikrulislamjeto/PH_assignment-9_RentalHub-Client |

## Tech stack

| Area | Packages |
| --- | --- |
| Server | `express` 5 |
| Database | `mongodb` (official driver) |
| Auth | `jose` (verifies EdDSA JWTs against Better Auth's `jwks` collection) |
| Payments | `stripe` (Checkout Sessions, session verification) |
| Config | `dotenv` |
| Middleware | `cors` |

## Features

- Equipment CRUD with server-side search, filtering, sorting, and a capped
  MongoDB `limit` (default sort: newest).
- Admin approval workflow (`Pending` → `Approved` / `Rejected`).
- Booking creation with server-calculated totals based on rental type, quantity,
  and duration; availability checks against current stock.
- Role-scoped reads: customers see their own bookings, owners see bookings for
  their own equipment, admins see everything.
- Stripe Checkout for each unpaid booking, plus idempotent payment verification
  that records the transaction and marks the booking paid.
- Favorites per user.
- JWT verification via Better Auth's public keys, with `verifyCustomer`,
  `verifyOwner`, and `verifyAdmin` role guards.
- Restricted CORS allowlist, no `x-powered-by`, and a 1 MB JSON body limit.

## Getting started

```bash
npm install
npm run dev
```

The API listens on `http://localhost:5000` by default (`PORT` overrides it).

### Environment variables

Create `.env` in the project root. `.env` is gitignored — never commit real
credentials.

| Variable | Purpose |
| --- | --- |
| `DB_USER` | MongoDB database user |
| `DB_PASSWORD` | MongoDB database password |
| `STRIPE_SECRET_KEY` | Stripe secret key used to create and verify Checkout Sessions |
| `STRIPE_CURRENCY` | Optional ISO currency for payments (defaults to `bdt`) |
| `CLIENT_URL` | Deployed client origin allowed by CORS and used for Stripe redirect URLs (comma-separated list allowed) |
| `CORS_ORIGINS` | Optional additional allowed origins |
| `PORT` | Optional port override |

The MongoDB cluster host is configured in `index.js`; only credentials are read
from the environment.

## Scripts

| Command | Description |
| --- | --- |
| `npm start` | Start the API with Node (`node index.js`) |
| `npm run dev` | Start with Node's watch mode (`node --watch index.js`) |

## API overview

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/` | Public | Health message |
| `GET` | `/users` | Admin | List users (safe fields only) |
| `PATCH` | `/users/:id/role` | Admin | Change a user's role |
| `GET` | `/equipments` | Public | Search / filter / sort / limit listings |
| `GET` | `/equipments/:id` | Public | Single listing |
| `POST` | `/equipments` | Owner | Create a listing (starts `Pending`) |
| `PATCH` | `/equipments/:id` | Owner (own) or Admin | Update a listing |
| `PATCH` | `/equipments/:id/status` | Admin | Approve or reject a listing |
| `DELETE` | `/equipments/:id` | Owner (own) or Admin | Delete a listing |
| `GET` | `/favorites` | Any signed-in user | List the caller's favorites |
| `POST` | `/favorites` | Any signed-in user | Add a favorite |
| `DELETE` | `/favorites/:equipmentId` | Any signed-in user | Remove a favorite |
| `GET` | `/bookings` | Any signed-in user | Role-scoped booking list |
| `GET` | `/bookings/count` | Any signed-in user | Role-scoped booking count |
| `POST` | `/bookings` | Customer | Create a booking |
| `PATCH` | `/bookings/:id/status` | Owner (own equipment) or Admin | Update booking status |
| `POST` | `/bookings/:id/checkout` | Customer (own booking) | Start Stripe Checkout |
| `GET` | `/payments/status` | Any signed-in user | Payment lookup |
| `POST` | `/payments/checkout-verify` | Customer or Admin | Verify a paid session |

Private routes expect `Authorization: Bearer <jwt>`.

### Query parameters for `GET /equipments`

`search`, `category`, `status`, `rentalType`, `condition`, `location`,
`ownerId`, `minPrice`, `maxPrice`, `availability` (`available` /
`unavailable`), `limit` (max 100), and `sort` (`newest`, `oldest`,
`price-asc`, `price-desc`, `name-asc`, `name-desc`).

## Data collections

`user`, `account`, `session`, `jwks` (Better Auth); `equipments`, `bookings`,
`favorites`, `payments` (platform data).

## Deployment

1. Set `DB_USER`, `DB_PASSWORD`, `STRIPE_SECRET_KEY`, and `CLIENT_URL` in the
   host's environment. `CLIENT_URL` must be the deployed client origin, or
   browser requests will be rejected by CORS.
2. Allow the host to reach MongoDB Atlas. Dynamic-IP hosts (Vercel, Render,
   Railway) need `0.0.0.0/0` in the cluster's **Network Access** list, or an
   equivalent private endpoint. Otherwise requests fail with
   `MongoServerSelectionError: Server selection timed out`.
3. Start with `npm start` (Render, Railway, Fly.io, a VPS, etc.).
4. On Vercel, the `export default app` at the bottom of `index.js` is used as
   the serverless handler.
5. Confirm `GET <api-url>/` returns `RentalHub API is running!` and that the
   client can load data with CORS enabled.
