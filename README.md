# 🚗 NileRide — Juba's Ride Platform

## Quick Start
```bash
npm install
node server.js
# Open http://localhost:3000
```

## Pages
| URL | Who uses it |
|-----|------------|
| `http://localhost:3000` | Customers (signup, login, book rides) |
| `http://localhost:3000/admin.html` | You — manage rides, customers, drivers |
| `http://localhost:3000/driver.html` | Drivers — see assigned rides |

## Default Admin Password
```
NileRide2025!
```
Change it by setting the `ADMIN_PASSWORD` environment variable.

## Deploy to Render (Free)
1. Push this folder to a NEW GitHub repo
2. Go to render.com → New Web Service → connect repo
3. Build: `npm install` · Start: `node server.js`
4. Add environment variables:
   - `ADMIN_PASSWORD` = your secure password
   - `JWT_SECRET` = any long random string
5. Deploy — done ✅

## Environment Variables
| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `3000` | Server port |
| `ADMIN_PASSWORD` | `NileRide2025!` | Admin dashboard password |
| `JWT_SECRET` | `nileride-secret-2025` | Token signing key |
