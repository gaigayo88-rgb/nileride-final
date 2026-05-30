'use strict';
const express   = require('express');
const cors      = require('cors');
const path      = require('path');
const crypto    = require('crypto');
const bcrypt    = require('bcryptjs');
const jwt       = require('jsonwebtoken');
const Datastore = require('nedb');

const app  = express();
const PORT = process.env.PORT || 3000;
const JWT  = process.env.JWT_SECRET      || 'nileride-secret-2025';
const APWD = process.env.ADMIN_PASSWORD  || 'NileRide2025!';
const ATOK = crypto.createHash('sha256').update(APWD).digest('hex');

// ── DB — pure in-memory, no files, no corruption ever ─────────
// Data resets on restart. Upgrade to MongoDB Atlas for persistence.
const db = {
  users:   new Datastore(),
  rides:   new Datastore(),
  drivers: new Datastore(),
};
db.rides.ensureIndex({ fieldName: 'userId' });
db.rides.ensureIndex({ fieldName: 'status' });

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ── Helpers ───────────────────────────────────────────────────
const tok = (u, driver) => jwt.sign(
  { id: u._id, name: u.name, phone: u.phone || '', isDriver: !!driver },
  JWT, { expiresIn: '60d' }
);

const auth = (req, res, next) => {
  const h = (req.headers.authorization || '');
  if (!h.startsWith('Bearer ')) return res.status(401).json({ error: 'Please log in' });
  try { req.user = jwt.verify(h.slice(7), JWT); next(); }
  catch { res.status(401).json({ error: 'Session expired — please log in again' }); }
};

const adminAuth = (req, res, next) => {
  const t = req.headers['x-admin-token'] || req.query.token || '';
  if (t !== ATOK) return res.status(401).json({ error: 'Unauthorized' });
  next();
};

function ref() {
  const c = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return 'NR-' + Array.from({length:6}, () => c[Math.floor(Math.random()*c.length)]).join('');
}

function fare(type, isNight) {
  const base = { 'boda-boda':200, sedan:500, suv:900 }[type] || 500;
  const pkm  = { 'boda-boda':50,  sedan:80,  suv:120 }[type] || 80;
  const km   = Math.floor(Math.random() * 10) + 3;
  let f = base + km * pkm;
  if (isNight) f = Math.round(f * 1.2);
  return { fare: f, km };
}

// ── CHECK DUPLICATE (manual, no index conflict) ───────────────
function checkDuplicate(phone, email, cb) {
  if (!phone && !email) return cb(null, false);
  const orQuery = [];
  if (phone) orQuery.push({ phone });
  if (email) orQuery.push({ email });
  db.users.findOne({ $or: orQuery }, (err, existing) => cb(err, !!existing, existing));
}

// ════════════════════════════════════════════════════════════
// CUSTOMER AUTH — simple phone/email + password
// ════════════════════════════════════════════════════════════

app.post('/api/register', async (req, res) => {
  try {
    const name     = (req.body.name     || '').trim();
    const phone    = (req.body.phone    || '').trim().replace(/\s+/g, '');
    const email    = (req.body.email    || '').trim().toLowerCase();
    const password =  req.body.password || '';

    // Validate
    if (!name)                     return res.status(400).json({ error: 'Enter your full name' });
    if (!phone && !email)          return res.status(400).json({ error: 'Enter a phone number or email' });
    if (password.length < 6)       return res.status(400).json({ error: 'Password must be at least 6 characters' });
    if (email && !/\S+@\S+\.\S+/.test(email)) return res.status(400).json({ error: 'Email looks invalid' });

    // Manual duplicate check — no index conflict possible
    checkDuplicate(phone || null, email || null, async (err, exists) => {
      if (err)    return res.status(500).json({ error: 'Server error — try again' });
      if (exists) return res.status(409).json({ error: 'An account with this phone/email already exists. Please log in.' });

      const hash = await bcrypt.hash(password, 10);
      const user = { name, password: hash, role: 'customer', totalRides: 0, createdAt: new Date().toISOString() };
      if (phone) user.phone = phone;
      if (email) user.email = email;

      db.users.insert(user, (err2, doc) => {
        if (err2) {
          console.error('[register] insert error:', err2.message);
          return res.status(500).json({ error: 'Could not create account — try again' });
        }
        res.status(201).json({ success: true, token: tok(doc), user: { id: doc._id, name: doc.name, phone: doc.phone || '', email: doc.email || '' } });
      });
    });
  } catch(e) {
    console.error('[register] crash:', e.message);
    res.status(500).json({ error: 'Something went wrong — try again' });
  }
});

app.post('/api/login', (req, res) => {
  try {
    const phone    = (req.body.phone || '').trim().replace(/\s+/g,'');
    const email    = (req.body.email || '').trim().toLowerCase();
    const password =  req.body.password || '';
    const id = phone || email;

    if (!id)       return res.status(400).json({ error: 'Enter your phone number or email' });
    if (!password) return res.status(400).json({ error: 'Enter your password' });

    const query = phone ? { phone } : { email };
    db.users.findOne(query, async (err, user) => {
      if (err || !user) return res.status(401).json({ error: 'No account found — please register first' });
      const ok = await bcrypt.compare(password, user.password);
      if (!ok) return res.status(401).json({ error: 'Wrong password — try again' });
      res.json({ success: true, token: tok(user), user: { id: user._id, name: user.name, phone: user.phone || '', email: user.email || '', totalRides: user.totalRides || 0 } });
    });
  } catch(e) {
    console.error('[login] crash:', e.message);
    res.status(500).json({ error: 'Something went wrong — try again' });
  }
});

app.get('/api/me', auth, (req, res) => {
  db.users.findOne({ _id: req.user.id }, (err, u) => {
    if (!u) return res.status(404).json({ error: 'User not found' });
    res.json({ id: u._id, name: u.name, phone: u.phone || '', email: u.email || '', totalRides: u.totalRides || 0, createdAt: u.createdAt });
  });
});

app.patch('/api/me', auth, async (req, res) => {
  const { name, email, password, newPassword } = req.body || {};
  const upd = {};
  if (name) upd.name = name.trim();
  if (email) upd.email = email.trim().toLowerCase();
  if (newPassword) {
    if (!password) return res.status(400).json({ error: 'Current password required' });
    const u = await new Promise(r => db.users.findOne({ _id: req.user.id }, (e,x) => r(x)));
    if (!u) return res.status(404).json({ error: 'Not found' });
    if (!await bcrypt.compare(password, u.password)) return res.status(401).json({ error: 'Wrong current password' });
    upd.password = await bcrypt.hash(newPassword, 10);
  }
  db.users.update({ _id: req.user.id }, { $set: upd }, {}, err => {
    if (err) return res.status(500).json({ error: 'Update failed' });
    res.json({ success: true });
  });
});

// ════════════════════════════════════════════════════════════
// RIDES
// ════════════════════════════════════════════════════════════

app.get('/api/fare', (req, res) => {
  const { type } = req.query;
  const h = new Date().getHours(), night = h >= 22 || h < 5;
  const { fare: f, km } = fare(type, night);
  res.json({ estimatedFare: f, estimatedKm: km, nightSurcharge: night });
});

app.post('/api/rides', auth, (req, res) => {
  const { vehicleType, pickup, destination, date, time, paymentMethod, notes } = req.body || {};
  if (!vehicleType || !pickup || !destination)
    return res.status(400).json({ error: 'Vehicle, pickup and destination required' });
  const h = time ? parseInt(time) : new Date().getHours();
  const { fare: f, km } = fare(vehicleType, h >= 22 || h < 5);
  const ride = {
    ref: ref(), userId: req.user.id, customerName: req.user.name, customerPhone: req.user.phone || '',
    vehicleType, pickup, destination,
    date: date || new Date().toISOString().split('T')[0],
    time: time || new Date().toTimeString().slice(0,5),
    paymentMethod: paymentMethod || 'Cash (SSP)', notes: notes || '',
    status: 'pending', estimatedFare: f, estimatedKm: km,
    driverAssigned: null, driverName: null, adminNotes: '',
    createdAt: new Date().toISOString(),
  };
  db.rides.insert(ride, (err, doc) => {
    if (err) return res.status(500).json({ error: 'Booking failed' });
    db.users.update({ _id: req.user.id }, { $inc: { totalRides: 1 } }, {}, () => {});
    res.status(201).json({ success: true, ref: doc.ref, estimatedFare: doc.estimatedFare, vehicleType: doc.vehicleType });
  });
});

app.get('/api/rides', auth, (req, res) => {
  db.rides.find({ userId: req.user.id }).sort({ createdAt: -1 }).exec((err, rides) => {
    res.json({ rides: rides || [] });
  });
});

app.get('/api/rides/:ref', auth, (req, res) => {
  db.rides.findOne({ ref: req.params.ref.toUpperCase(), userId: req.user.id }, (err, ride) => {
    if (!ride) return res.status(404).json({ error: 'Ride not found' });
    res.json(ride);
  });
});

// ════════════════════════════════════════════════════════════
// DRIVER
// ════════════════════════════════════════════════════════════

app.post('/api/driver/login', async (req, res) => {
  const { phone, password } = req.body || {};
  if (!phone || !password) return res.status(400).json({ error: 'Phone and password required' });
  db.drivers.findOne({ phone: phone.replace(/\s+/g,'') }, async (err, d) => {
    if (!d) return res.status(401).json({ error: 'Driver not found' });
    if (!await bcrypt.compare(password, d.password)) return res.status(401).json({ error: 'Wrong password' });
    const token = jwt.sign({ id: d._id, name: d.name, isDriver: true }, JWT, { expiresIn: '60d' });
    res.json({ success: true, token, driver: { id: d._id, name: d.name, vehicleType: d.vehicleType, plate: d.plate } });
  });
});

const driverAuth = (req, res, next) => {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ')) return res.status(401).json({ error: 'Login required' });
  try { const d = jwt.verify(h.slice(7), JWT); if (!d.isDriver) return res.status(403).json({ error: 'Drivers only' }); req.driver = d; next(); }
  catch { res.status(401).json({ error: 'Session expired' }); }
};

app.get('/api/driver/rides', driverAuth, (req, res) => {
  db.rides.find({ driverAssigned: req.driver.id }).sort({ createdAt: -1 }).exec((err, r) => res.json({ rides: r || [] }));
});
app.patch('/api/driver/rides/:id', driverAuth, (req, res) => {
  const { status } = req.body;
  if (!['completed','cancelled'].includes(status)) return res.status(400).json({ error: 'Invalid' });
  db.rides.update({ _id: req.params.id, driverAssigned: req.driver.id }, { $set: { status } }, {}, (e, n) => {
    if (n === 0) return res.status(404).json({ error: 'Not found' });
    res.json({ success: true });
  });
});

// ════════════════════════════════════════════════════════════
// ADMIN
// ════════════════════════════════════════════════════════════

app.post('/api/admin/login', (req, res) => {
  if ((req.body||{}).password === APWD) res.json({ success: true, token: ATOK });
  else res.status(401).json({ error: 'Wrong password' });
});

app.get('/api/admin/rides', adminAuth, (req, res) => {
  const { status, vehicleType, search, page=1, limit=50 } = req.query;
  const q = {};
  if (status) q.status = status;
  if (vehicleType) q.vehicleType = vehicleType;
  db.rides.find(q).sort({ createdAt: -1 }).exec((err, rides) => {
    let list = rides;
    if (search) { const s = search.toLowerCase(); list = rides.filter(r => (r.ref+r.customerName+r.customerPhone+r.pickup+r.destination).toLowerCase().includes(s)); }
    const total = list.length, skip = (parseInt(page)-1)*parseInt(limit);
    res.json({ total, page: parseInt(page), rides: list.slice(skip, skip+parseInt(limit)) });
  });
});

app.get('/api/admin/stats', adminAuth, (req, res) => {
  const today = new Date().toISOString().split('T')[0];
  db.rides.find({}, (e1, rides) => {
    db.users.count({ role:'customer' }, (e2, uc) => {
      db.drivers.count({}, (e3, dc) => {
        const bt={}, bs={};
        let rev=0;
        rides.forEach(r => { bt[r.vehicleType]=(bt[r.vehicleType]||0)+1; bs[r.status]=(bs[r.status]||0)+1; if(r.status==='completed') rev+=(r.estimatedFare||0); });
        res.json({ totalRides:rides.length, todayRides:rides.filter(r=>r.createdAt.startsWith(today)).length, customers:uc, drivers:dc, pending:bs.pending||0, assigned:bs.assigned||0, completed:bs.completed||0, cancelled:bs.cancelled||0, revenue:rev, byType:bt });
      });
    });
  });
});

app.get('/api/admin/customers', adminAuth, (req, res) => {
  db.users.find({ role:'customer' }).sort({ createdAt:-1 }).exec((e,u) => res.json({ customers: u.map(x=>({ id:x._id,name:x.name,phone:x.phone||'',email:x.email||'',totalRides:x.totalRides||0,createdAt:x.createdAt })) }));
});

app.get('/api/admin/drivers', adminAuth, (req, res) => {
  db.drivers.find({}).sort({ createdAt:-1 }).exec((e,d) => res.json({ drivers: d.map(x=>({ id:x._id,name:x.name,phone:x.phone,vehicleType:x.vehicleType,plate:x.plate,rating:x.rating,status:x.status })) }));
});

app.post('/api/admin/drivers', adminAuth, async (req, res) => {
  const { name, phone, vehicleType, plate, password } = req.body||{};
  if (!name||!phone||!vehicleType||!plate||!password) return res.status(400).json({ error: 'All fields required' });
  const hash = await bcrypt.hash(password, 10);
  db.drivers.insert({ name, phone: phone.replace(/\s+/g,''), vehicleType, plate, password:hash, rating:5.0, totalRides:0, status:'active', createdAt:new Date().toISOString() }, (err, doc) => {
    if (err) return res.status(500).json({ error: 'Failed' });
    res.status(201).json({ success:true, driver:{ id:doc._id,name:doc.name,phone:doc.phone } });
  });
});

app.patch('/api/admin/rides/:id', adminAuth, (req, res) => {
  const { status, driverAssigned, driverName, notes } = req.body||{};
  const upd = { updatedAt: new Date().toISOString() };
  if (status!==undefined)         upd.status         = status;
  if (driverAssigned!==undefined) upd.driverAssigned = driverAssigned;
  if (driverName!==undefined)     upd.driverName     = driverName;
  if (notes!==undefined)          upd.adminNotes     = notes;
  db.rides.update({ _id:req.params.id }, { $set:upd }, {}, (err,n) => {
    if (n===0) return res.status(404).json({ error:'Not found' });
    db.rides.findOne({ _id:req.params.id }, (e,r) => res.json({ success:true, ride:r }));
  });
});

app.delete('/api/admin/rides/:id', adminAuth, (req, res) => {
  db.rides.remove({ _id:req.params.id }, {}, (err, n) => {
    if (n===0) return res.status(404).json({ error:'Not found' });
    res.json({ success:true });
  });
});

app.get('/api/admin/export', adminAuth, (req, res) => {
  db.rides.find({}).sort({ createdAt:-1 }).exec((err, rides) => {
    const h = ['ref','status','vehicleType','customerName','customerPhone','pickup','destination','date','time','paymentMethod','estimatedFare','driverName','createdAt'];
    const csv = [h.join(','), ...rides.map(r => h.map(k => `"${String(r[k]??'').replace(/"/g,'""')}"`).join(','))].join('\n');
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition',`attachment; filename="nileride-${new Date().toISOString().split('T')[0]}.csv"`);
    res.send(csv);
  });
});

app.get('/*', (req, res) => res.sendFile(path.join(__dirname,'public','index.html')));

app.listen(PORT, () => {
  console.log(`\n🚗 NileRide running on http://localhost:${PORT}`);
  console.log(`   Admin: http://localhost:${PORT}/admin.html  (password: ${APWD})`);
  console.log(`   Driver: http://localhost:${PORT}/driver.html\n`);
});
