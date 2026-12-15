import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import dns from 'node:dns';
import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';
import { MongoClient, ObjectId } from 'mongodb';
import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

/**
 * Equipment query contract (keep in sync with the client's types/equipment.ts).
 *
 * GET /equipments accepts these optional query params:
 *   search      case-insensitive match on name, category, brand, model, location, description
 *   category    category match (case-insensitive)
 *   status      status match (case-insensitive: Pending | Approved | Rejected)
 *   rentalType  rental type match (case-insensitive: Daily | Weekly | Monthly)
 *   condition   condition match (case-insensitive: New | Excellent | Good | Fair)
 *   location    case-insensitive location match
 *   availability  available (quantity > 0) | unavailable (quantity <= 0)
 *   ownerId     matches the embedded owner.id
 *   minPrice    minimum price (inclusive)
 *   maxPrice    maximum price (inclusive)
 *   limit       maximum number of documents returned (applied via MongoDB limit, capped at 100)
 *   sort        newest (default) | oldest | price-asc | price-desc | name-asc | name-desc
 *
 * Param names are matched case-insensitively (`rentaltype` works) and a few
 * common aliases are accepted (`q` -> search, `conditon` -> condition,
 * `min_price`/`max_price` -> minPrice/maxPrice). Match values are trimmed and
 * compared case-insensitively.
 *
 * The response stays a plain JSON array so existing clients keep working.
 *
 * @typedef {Object} EquipmentQuery
 * @property {string} [search]
 * @property {string} [category]
 * @property {string} [status]
 * @property {string} [rentalType]
 * @property {string} [condition]
 * @property {string} [location]
 * @property {string} [ownerId]
 * @property {string|number} [minPrice]
 * @property {string|number} [maxPrice]
 * @property {string|number} [limit]
 * @property {string} [sort]
 */

const app = express();
const port = process.env.PORT || 5000;

// Restrict browser access to the deployed client origin(s). Non-browser
// requests (server actions, health checks, curl) carry no Origin header and
// are still allowed; browser origins are matched against CLIENT_URL (which
// may be a comma-separated list) plus localhost in development.
const ALLOWED_CLIENT_ORIGINS = [
    process.env.CLIENT_URL,
    process.env.CORS_ORIGINS,
]
    .filter(Boolean)
    .flatMap((value) => String(value).split(','))
    .map((value) => value.trim().replace(/\/+$/, ''))
    .filter(Boolean);

function isAllowedOrigin(origin) {
    if (!origin) return true;

    const normalized = String(origin).trim().replace(/\/+$/, '');

    if (ALLOWED_CLIENT_ORIGINS.includes(normalized)) {
        return true;
    }

    if (process.env.NODE_ENV === 'production') {
        return false;
    }

    try {
        const url = new URL(normalized);
        return (
            ['http:', 'https:'].includes(url.protocol) &&
            ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
        );
    } catch {
        return false;
    }
}

// Middleware
app.disable('x-powered-by');
app.use((req, res, next) => {
    const origin = req.headers.origin;

    if (origin && !isAllowedOrigin(origin)) {
        return res.status(403).send({ message: 'Origin not allowed by CORS policy.' });
    }

    return next();
});
app.use(
    cors({
        origin(origin, callback) {
            if (!origin || isAllowedOrigin(origin)) {
                return callback(null, origin ?? false);
            }
            return callback(null, false);
        },
        credentials: true,
        methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization'],
    })
);
app.use(express.json({ limit: '1mb' }));

const myLogger = (req, res, next) => {
    console.log(`Incoming request: ${req.method} ${req.originalUrl}`);
    next();
}

/**
 * Verifies the Better Auth JWT sent by the client app.
 *
 * The client signs in through Better Auth (jwt plugin), which signs short-lived
 * EdDSA JWTs. Its public keys live in the shared `jwks` collection, so the API
 * verifies tokens locally instead of calling the Next.js server. The resolved
 * user is attached as `req.user` for the route handlers.
 */
const verifyToken = async (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader?.startsWith('Bearer ')) {
        return res.status(401).send({ message: 'Unauthorized' });
    }

    const token = authHeader.slice('Bearer '.length).trim();

    if (!token) {
        return res.status(401).send({ message: 'Unauthorized' });
    }

    try {
        const { kid } = decodeProtectedHeader(token);

        if (!kid || !ObjectId.isValid(kid)) {
            return res.status(401).send({ message: 'Unauthorized' });
        }

        const key = await jwks.findOne({ _id: new ObjectId(kid) });

        if (!key) {
            return res.status(401).send({ message: 'Unauthorized' });
        }

        const publicKey = await importJWK(
            JSON.parse(key.publicKey),
            key.alg ?? 'EdDSA'
        );
        const { payload } = await jwtVerify(token, publicKey);

        const userId = payload.sub ?? payload.id;

        if (!userId || !ObjectId.isValid(userId)) {
            return res.status(401).send({ message: 'Unauthorized' });
        }

        const user = await users.findOne({ _id: new ObjectId(userId) });

        if (!user) {
            return res.status(401).send({ message: 'Unauthorized' });
        }

        req.user = user;
        return next();
    } catch (error) {
        console.warn('Rejected API token:', error.message);
        return res.status(401).send({ message: 'Unauthorized' });
    }
};

const verifyCustomer = async (req, res, next) => {
    if(req.user.role !== 'Customer') {
        res.status(403).send({ message: 'Forbidden: Only customers can access this endpoint.' });
        return;
    }
    next();
}
const verifyOwner = async (req, res, next) => {
    if(req.user.role !== 'Owner') {
        res.status(403).send({ message: 'Forbidden: Only owners can access this endpoint.' });
        return;
    }
    next();
}

const verifyAdmin = async (req, res, next) => {
    if(req.user.role !== 'Admin') {
        res.status(403).send({ message: 'Forbidden: Only admins can access this endpoint.' });
        return;
    }
    next();
}


const EQUIPMENT_COLLECTIONS = ['equipments', 'equipment', 'equipements'];

// `mongodb+srv://` URIs are resolved with Node's own DNS resolver (c-ares).
// If the machine hands Node a dead DNS server (e.g. a stale 127.0.0.1 left
// behind by a VPN/proxy client), the SRV lookup fails with ECONNREFUSED even
// though the OS resolver works. Check the lookup first and fall back to public
// resolvers when the configured ones are unusable.
async function ensureSrvResolution(hostname) {
    const srvRecord = `_mongodb._tcp.${hostname}`;

    try {
        return await dns.promises.resolveSrv(srvRecord);
    } catch (err) {
        const fallbackServers = ['1.1.1.1', '8.8.8.8'];
        console.warn(
            `DNS SRV lookup failed (${err.code}). Retrying with ${fallbackServers.join(', ')}...`
        );
        dns.setServers(fallbackServers);
        return dns.promises.resolveSrv(srvRecord);
    }
}

const client = new MongoClient(`mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASSWORD}@${'cluster0.3ylmuh3.mongodb.net'}/`);

const connectedClient = await connectToMongoDB();
const database = connectedClient.db("rentalhubdb");
const users = database.collection("user");
const jwks = database.collection("jwks");
const equipments = database.collection("equipments");
const bookings = database.collection("bookings");
const payments = database.collection("payments");
const favorites = database.collection("favorites");

export async function connectToMongoDB() {
    try {
        await ensureSrvResolution('cluster0.3ylmuh3.mongodb.net');
        await client.connect();
        await client.db().command({ ping: 1 });
        console.log("You successfully connected to MongoDB!");
        return client;
    } catch (err) {
        console.error("Failed to connect to MongoDB:", err.message);
        throw err;
    }
}

// ─── Equipment query helpers ─────────────────────────────────────────────────

function firstQueryValue(value) {
    return Array.isArray(value) ? value[0] : value;
}

function toNumber(value) {
    const raw = firstQueryValue(value);
    if (raw === undefined || raw === null || raw === '') return undefined;
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : undefined;
}

const MAX_EQUIPMENT_LIMIT = 100;

/** Parses a positive integer `limit` query param, capped for safety. */
function parseLimit(value) {
    const raw = firstQueryValue(value);
    if (raw === undefined || raw === null || raw === '') return undefined;
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 1) return undefined;
    return Math.min(parsed, MAX_EQUIPMENT_LIMIT);
}

function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Case-insensitive exact match, so `?condition=fair` matches "Fair". */
function exactInsensitive(value) {
    return new RegExp(`^${escapeRegExp(String(value).trim())}$`, 'i');
}

/**
 * Reads a query param by any of the given names. Key casing is ignored, so
 * `rentaltype`, `rentalType` and `RENTALTYPE` all resolve, and the extra names
 * are tolerated aliases (`conditon` -> `condition`, `q` -> `search`).
 */
function readParam(params, ...names) {
    for (const name of names) {
        if (params[name] !== undefined) return params[name];
    }

    const wanted = new Set(names.map((name) => name.toLowerCase()));
    for (const [key, value] of Object.entries(params)) {
        if (wanted.has(key.toLowerCase())) return value;
    }

    return undefined;
}

/**
 * Builds the MongoDB filter for the supported query params.
 * @param {Record<string, unknown>} [params]
 * @returns {Record<string, unknown>}
 */
function buildEquipmentQuery(params = {}) {
    const query = {};

    const search = String(firstQueryValue(readParam(params, 'search', 'q')) ?? '').trim();
    if (search) {
        const pattern = new RegExp(escapeRegExp(search), 'i');
        query.$or = [
            { name: pattern },
            { category: pattern },
            { brand: pattern },
            { model: pattern },
            { location: pattern },
            { description: pattern },
        ];
    }

    const category = firstQueryValue(readParam(params, 'category'));
    if (category) query.category = exactInsensitive(category);

    const status = firstQueryValue(readParam(params, 'status'));
    if (status) query.status = exactInsensitive(status);

    const rentalType = firstQueryValue(readParam(params, 'rentalType', 'rental_type'));
    if (rentalType) query.rentalType = exactInsensitive(rentalType);

    const condition = firstQueryValue(readParam(params, 'condition', 'conditon'));
    if (condition) query.condition = exactInsensitive(condition);

    const location = firstQueryValue(readParam(params, 'location'));
    if (location) query.location = new RegExp(escapeRegExp(String(location).trim()), 'i');

    const ownerId = firstQueryValue(readParam(params, 'ownerId', 'owner'));
    if (ownerId) query['owner.id'] = ownerId;

    const minPrice = toNumber(readParam(params, 'minPrice', 'min_price'));
    const maxPrice = toNumber(readParam(params, 'maxPrice', 'max_price'));
    if (minPrice !== undefined || maxPrice !== undefined) {
        query.price = {};
        if (minPrice !== undefined) query.price.$gte = minPrice;
        if (maxPrice !== undefined) query.price.$lte = maxPrice;
    }

    const availability = String(firstQueryValue(readParam(params, 'availability')) ?? '')
        .trim()
        .toLowerCase();
    if (availability === 'available') query.quantity = { $gt: 0 };
    if (availability === 'unavailable') query.quantity = { $lte: 0 };

    return query;
}

const EQUIPMENT_SORTS = {
    newest: { createdAt: -1 },
    oldest: { createdAt: 1 },
    'price-asc': { price: 1 },
    'price-desc': { price: -1 },
    'name-asc': { name: 1 },
    'name-desc': { name: -1 },
};

function getEquipmentSort(sort) {
    const key = String(firstQueryValue(sort) ?? '').trim().toLowerCase();
    return EQUIPMENT_SORTS[key] ?? EQUIPMENT_SORTS.newest;
}

/**
 * Picks the first equipment collection that actually contains documents, so a
 * filter that legitimately matches nothing doesn't fall back to another
 * collection's unfiltered data.
 */
async function resolveEquipmentCollection() {
    for (const name of EQUIPMENT_COLLECTIONS) {
        const collection = database.collection(name);
        const existing = await collection.findOne({}, { projection: { _id: 1 } });
        if (existing) return collection;
    }

    return equipments;
}

/** Accepts either a MongoDB ObjectId string or a plain string `id` field. */
function equipmentIdFilters(id) {
    const filters = [];

    if (ObjectId.isValid(id)) {
        filters.push({ _id: new ObjectId(id) });
    }

    filters.push({ id });
    filters.push({ _id: id });

    return filters;
}

/** Finds one equipment document across the known collections. */
async function findEquipmentById(id) {
    for (const name of EQUIPMENT_COLLECTIONS) {
        const collection = database.collection(name);
        const document = await collection.findOne({ $or: equipmentIdFilters(id) });
        if (document) return document;
    }

    return null;
}

function toIsoDate(value, fallback = null) {
    if (!value) return fallback;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? fallback : date.toISOString();
}

// ─── Booking helpers ─────────────────────────────────────────────────────────

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * Booking totals are always calculated on the server from the equipment price,
 * quantity and rental duration. The client-side amount is only a preview.
 */

function readText(value) {
    return typeof value === 'string' ? value.trim() : '';
}

/** Number of billable rental units (days / 7-day blocks / 30-day blocks). */
function countRentalUnits(startDate, endDate, rentalType) {
    const start = new Date(startDate).getTime();
    const end = new Date(endDate).getTime();

    if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) {
        return 0;
    }

    const days = Math.max(1, Math.ceil((end - start) / MS_PER_DAY));

    switch (String(rentalType || 'Daily').toLowerCase()) {
        case 'weekly':
            return Math.ceil(days / 7);
        case 'monthly':
            return Math.ceil(days / 30);
        default:
            return days;
    }
}

/** Authoritative booking total; the client-side total is only a preview. */
function calculateBookingTotal(price, quantity, rentalUnits) {
    return Math.max(
        0,
        Math.round(Number(price || 0) * Number(quantity || 0) * rentalUnits)
    );
}

function getFirstImageUrl(imageUrls) {
    if (Array.isArray(imageUrls)) {
        return readText(imageUrls[0]);
    }

    if (typeof imageUrls === 'string') {
        return readText(imageUrls.split('\n')[0]);
    }

    return '';
}

function getEquipmentCompanyName(equipment) {
    return (
        readText(equipment.companyName) ||
        readText(equipment.owner?.companyName) ||
        readText(equipment.owner?.name) ||
        'RentalHub'
    );
}

// Stripe amounts are stored in the smallest currency unit (poisha for BDT).
const STRIPE_CURRENCY = String(process.env.STRIPE_CURRENCY || 'bdt')
    .trim()
    .toLowerCase();

function toMinorUnits(amount) {
    return Math.round(Number(amount || 0) * 100);
}

function firstHeaderValue(value) {
    return Array.isArray(value) ? readText(value[0]) : readText(value);
}

/** Public origin of the Next.js client used for Stripe success/cancel URLs. */
function getClientBaseUrl(req) {
    const configured = String(
        process.env.CLIENT_URL || process.env.CLIENT_BASE_URL || ''
    )
        .split(',')[0]
        .trim()
        .replace(/\/+$/, '');

    if (configured) return configured;

    const origin = firstHeaderValue(req.headers?.origin);
    if (origin) return origin.replace(/\/+$/, '');

    // Server-to-server calls from the Next.js app (server actions) carry the
    // API host, not the browser origin. `CLIENT_URL` should be set in
    // production; in local development the client runs on port 3000.
    return 'http://localhost:3000';
}

/** A booking belongs to the customer who created it (id is canonical). */
function isBookingCustomer(booking, user) {
    if (!booking || !user) return false;

    const requesterId = String(user._id ?? user.id ?? '');
    const bookingUserId = readText(String(booking.userId ?? ''));

    if (bookingUserId) {
        return bookingUserId === requesterId;
    }

    const bookingEmail = readText(booking.userEmail).toLowerCase();
    const userEmail = readText(user.email).toLowerCase();

    return Boolean(bookingEmail) && bookingEmail === userEmail;
}

// ─── Routes ──────────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
    res.send('RentalHub API is running!');
});

app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
    // The admin directory only needs these fields; never expose password
    // hashes, tokens or other internal account details from the user document.
    const result = await users
        .find(
            {},
            {
                projection: {
                    _id: 1,
                    id: 1,
                    name: 1,
                    email: 1,
                    image: 1,
                    role: 1,
                    emailVerified: 1,
                    createdAt: 1,
                    updatedAt: 1,
                },
            }
        )
        .toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result);
});

// Canonical roles. The client app's route guards compare these exact strings,
// so requests are normalized instead of storing whatever casing was sent.
const USER_ROLES = ['Customer', 'Owner', 'Admin'];

app.patch('/users/:id/role', verifyToken, verifyAdmin, async (req, res) => {
    const { id } = req.params;
    const requestedRole =
        typeof req.body?.role === 'string' ? req.body.role.trim() : '';

    const role = USER_ROLES.find(
        (knownRole) => knownRole.toLowerCase() === requestedRole.toLowerCase()
    );

    if (!role) {
        return res.status(400).send({
            message: `Invalid role. Use one of: ${USER_ROLES.join(', ')}.`,
        });
    }

    if (!ObjectId.isValid(id)) {
        return res.status(400).send({ message: 'Invalid user id.' });
    }

    // `findOneAndUpdate` returns the updated document (or null when no user
    // matched) so the client can render the saved role without refetching.
    const user = await users.findOneAndUpdate(
        { _id: new ObjectId(id) },
        { $set: { role, updatedAt: new Date() } },
        { returnDocument: 'after' }
    );

    if (!user) {
        return res.status(404).send({ message: 'User not found.' });
    }

    res.send(user);
});

// equipments related apis
app.get(['/equipments', '/equipements', '/equipment'], async (req, res) => {
    const filter = buildEquipmentQuery(req.query);
    const limit = parseLimit(readParam(req.query, 'limit'));
    const collection = await resolveEquipmentCollection();
    const cursor = collection
        .find(filter)
        .sort(getEquipmentSort(readParam(req.query, 'sort')));

    if (limit !== undefined) {
        cursor.limit(limit);
    }

    const result = await cursor.toArray();

    // Always reflect the current query; never let a browser/proxy cache a
    // previous (unfiltered) response.
    res.set('Cache-Control', 'no-store');
    res.send(result);
});

app.get('/equipments/:id', async (req, res) => {
    const equipment = await findEquipmentById(req.params.id);

    if (!equipment) {
        return res.status(404).send({ message: 'Equipment not found.' });
    }

    res.set('Cache-Control', 'no-store');
    res.send(equipment);
});

app.post('/equipments', verifyToken, verifyOwner, async (req, res) => {
    const body = req.body ?? {};

    if (!body.name || !body.category || !body.price || !body.location) {
        return res.status(400).send({
            message: 'Missing required fields: name, category, price, location',
        });
    }

    // Never trust the owner sent by the client: a listing always belongs to
    // the signed-in owner, and new listings always start as pending.
    const equipment = {
        ...body,
        owner: {
            id: req.user._id.toString(),
            name: req.user.name ?? '',
            email: req.user.email ?? '',
            image: req.user.image ?? '',
        },
        price: Number(body.price) || 0,
        quantity: Number(body.quantity) || 1,
        status: 'Pending',
        createdAt: new Date().toISOString(),
    };

    delete equipment.ownerId;

    const result = await equipments.insertOne(equipment);

    res.status(201).send({
        success: true,
        insertedId: result.insertedId.toString(),
        data: equipment,
    });
});

async function deleteEquipmentById(id) {
    const filters = equipmentIdFilters(id);

    for (const name of EQUIPMENT_COLLECTIONS) {
        const collection = database.collection(name);

        for (const filter of filters) {
            const result = await collection.deleteOne(filter);
            if (result.deletedCount > 0) {
                return result.deletedCount;
            }
        }
    }

    return 0;
}

/** Returns the document plus the collection it actually lives in. */
async function findEquipmentRecordById(id) {
    for (const name of EQUIPMENT_COLLECTIONS) {
        const collection = database.collection(name);
        const document = await collection.findOne({ $or: equipmentIdFilters(id) });
        if (document) return { collection, document };
    }

    return null;
}

function isEquipmentOwner(equipment, user) {
    const ownerId =
        equipment?.owner?.id != null
            ? String(equipment.owner.id)
            : equipment?.ownerId != null
                ? String(equipment.ownerId)
                : null;

    return Boolean(ownerId) && ownerId === String(user?._id ?? '');
}

const EQUIPMENT_EDITABLE_STRING_FIELDS = [
    'name',
    'category',
    'description',
    'brand',
    'model',
    'condition',
    'location',
    'terms',
    'companyName',
    'rentalType',
];

const EQUIPMENT_STATUSES = ['Pending', 'Approved', 'Rejected'];

/**
 * Builds the sanitized `$set` payload for equipment edits. Only known fields
 * are copied; ownership and timestamps can never be overwritten by a client.
 */
function buildEquipmentUpdate(body, { allowStatus }) {
    const update = {};

    for (const field of EQUIPMENT_EDITABLE_STRING_FIELDS) {
        if (body[field] !== undefined) {
            if (typeof body[field] !== 'string') {
                return { error: `${field} must be a string.` };
            }
            const value = body[field].trim();
            if (['name', 'category', 'location', 'rentalType'].includes(field) && !value) {
                return { error: `${field} cannot be empty.` };
            }
            update[field] = value;
        }
    }

    if (body.imageUrls !== undefined) {
        if (typeof body.imageUrls === 'string' || Array.isArray(body.imageUrls)) {
            update.imageUrls = body.imageUrls;
        } else {
            return { error: 'imageUrls must be a string or an array of strings.' };
        }
    }

    if (body.price !== undefined) {
        const price = Number(body.price);
        if (!Number.isFinite(price) || price < 0) {
            return { error: 'Rental price must be a non-negative number.' };
        }
        update.price = price;
    }

    if (body.quantity !== undefined) {
        const quantity = Number(body.quantity);
        if (!Number.isInteger(quantity) || quantity < 1) {
            return { error: 'Quantity must be a whole number of at least 1.' };
        }
        update.quantity = quantity;
    }

    if (body.status !== undefined) {
        if (!allowStatus) {
            return { error: 'Only admins can change an equipment listing status.' };
        }
        const requested = String(body.status).trim().toLowerCase();
        const status = EQUIPMENT_STATUSES.find(
            (candidate) => candidate.toLowerCase() === requested
        );
        if (!status) {
            return {
                error: `Invalid equipment status. Use one of: ${EQUIPMENT_STATUSES.join(', ')}.`,
            };
        }
        update.status = status;
    }

    return { update };
}

// Admin-only approval workflow: PATCH /equipments/:id/status { status }.
app.patch('/equipments/:id/status', verifyToken, verifyAdmin, async (req, res) => {
    const id = readText(req.params.id);
    const requested = readText(req.body?.status).toLowerCase();

    if (!id) {
        return res.status(400).send({ message: 'Missing equipment id.' });
    }

    const status = EQUIPMENT_STATUSES.find(
        (candidate) => candidate.toLowerCase() === requested
    );

    if (!status) {
        return res.status(400).send({
            message: `Invalid equipment status. Use one of: ${EQUIPMENT_STATUSES.join(', ')}.`,
        });
    }

    const record = await findEquipmentRecordById(id);

    if (!record) {
        return res.status(404).send({ message: 'Equipment not found.' });
    }

    const updated = await record.collection.findOneAndUpdate(
        { _id: record.document._id },
        { $set: { status, updatedAt: new Date().toISOString() } },
        { returnDocument: 'after' }
    );

    res.send({ success: true, equipment: updated, data: updated });
});

// Update a listing: admins may edit any listing (including status); owners may
// only edit their own listings, which are sent back to Pending for re-review.
app.patch('/equipments/:id', verifyToken, async (req, res) => {
    const id = readText(req.params.id);

    if (!id) {
        return res.status(400).send({ message: 'Missing equipment id.' });
    }

    const record = await findEquipmentRecordById(id);

    if (!record) {
        return res.status(404).send({ message: 'Equipment not found.' });
    }

    const role = String(req.user.role ?? '').toLowerCase();
    const isAdmin = role === 'admin';
    const isOwner = role === 'owner' && isEquipmentOwner(record.document, req.user);

    if (!isAdmin && !isOwner) {
        return res.status(403).send({
            message: 'Forbidden: You can only update your own equipment listings.',
        });
    }

    const { update, error } = buildEquipmentUpdate(req.body ?? {}, {
        allowStatus: isAdmin,
    });

    if (error) {
        return res.status(400).send({ message: error });
    }

    // Re-listing edited owner equipment always requires a fresh admin review.
    if (isOwner && !isAdmin) {
        update.status = 'Pending';
    }

    if (Object.keys(update).length === 0) {
        return res.status(400).send({ message: 'No equipment fields to update.' });
    }

    update.updatedAt = new Date().toISOString();

    const updated = await record.collection.findOneAndUpdate(
        { _id: record.document._id },
        { $set: update },
        { returnDocument: 'after' }
    );

    res.send({ success: true, equipment: updated, data: updated });
});

// Supports both `DELETE /equipments/:id` and `DELETE /equipments?id=...`.
// Admins can delete any listing; owners can delete their own listings only.
app.delete(['/equipments/:id', '/equipments', '/equipment/:id'], verifyToken, async (req, res) => {
    const id = readText(req.params.id || firstQueryValue(readParam(req.query, 'id')));

    if (!id) {
        return res.status(400).send({ message: 'Missing equipment id.' });
    }

    const record = await findEquipmentRecordById(id);

    if (!record) {
        return res.status(404).send({ message: 'Equipment not found.' });
    }

    const role = String(req.user.role ?? '').toLowerCase();
    const isAdmin = role === 'admin';
    const isOwner = role === 'owner' && isEquipmentOwner(record.document, req.user);

    if (!isAdmin && !isOwner) {
        return res.status(403).send({
            message: 'Forbidden: You can only delete your own equipment listings.',
        });
    }

    const deletedCount = await deleteEquipmentById(String(id));

    if (deletedCount === 0) {
        return res.status(404).send({ message: 'Equipment not found.' });
    }

    res.send({ success: true, deletedId: String(id) });
});

// �"?�"?�"? Favorites �"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?�"?

app.get('/favorites', verifyToken, async (req, res) => {
    const userId = req.user._id.toString();
    const result = await favorites
        .find({ userId })
        .sort({ createdAt: -1 })
        .toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result);
});

app.post('/favorites', verifyToken, async (req, res) => {
    const equipmentId = readText(req.body?.equipmentId);

    if (!equipmentId) {
        return res.status(400).send({ message: 'Missing equipment id.' });
    }

    const equipment = await findEquipmentById(equipmentId);

    if (!equipment) {
        return res.status(404).send({ message: 'Equipment not found.' });
    }

    const userId = req.user._id.toString();
    const now = new Date().toISOString();

    await favorites.updateOne(
        { userId, equipmentId },
        {
            $setOnInsert: { userId, equipmentId, createdAt: now },
            $set: { updatedAt: now },
        },
        { upsert: true }
    );

    res.status(201).send({
        success: true,
        favorite: { userId, equipmentId, createdAt: now },
    });
});

app.delete('/favorites/:equipmentId', verifyToken, async (req, res) => {
    const equipmentId = readText(req.params.equipmentId);

    if (!equipmentId) {
        return res.status(400).send({ message: 'Missing equipment id.' });
    }

    const userId = req.user._id.toString();
    await favorites.deleteOne({ userId, equipmentId });

    res.send({ success: true, equipmentId });
});

// Booking lifecycle statuses. Keep in sync with the client's BOOKING_STATUSES.
const BOOKING_STATUSES = [
    'Pending',
    'Confirmed',
    'Active',
    'Completed',
    'Cancelled',
    'Rejected',
];

// bookings related apis
app.get('/bookings', verifyToken, async (req, res) => {
    const userId = firstQueryValue(readParam(req.query, 'userId', 'user_id'));
    const email = firstQueryValue(readParam(req.query, 'email', 'userEmail', 'user_email'));
    const status = firstQueryValue(readParam(req.query, 'status'));
    const equipmentId = firstQueryValue(readParam(req.query, 'equipmentId', 'equipment_id'));
    const ownerId = firstQueryValue(readParam(req.query, 'ownerId', 'owner_id'));

    const query = {};

    // The customer filters replace each other (a booking belongs to one
    // customer), so they are combined with `$or` exactly as before.
    const customerFilters = [];
    if (userId) customerFilters.push({ userId: String(userId) });
    if (email) customerFilters.push({ userEmail: String(email) });

    if (customerFilters.length === 1) {
        Object.assign(query, customerFilters[0]);
    } else if (customerFilters.length > 1) {
        query.$or = customerFilters;
    }

    // These filters narrow the result set and are ANDed with the customer
    // filters, which is what the owner and equipment dashboards need.
    if (status) query.status = exactInsensitive(status);

    const requesterId = req.user._id.toString();
    const requesterRole = String(req.user.role ?? '').toLowerCase();
    const isAdmin = requesterRole === 'admin';

    if (equipmentId) {
        const equipment = await findEquipmentById(equipmentId);

        if (!equipment) {
            return res.status(404).send({ message: 'Equipment not found.' });
        }

        // Equipment documents embed their owner as `owner.id`, not `ownerId`.
        const equipmentOwnerId =
            equipment.owner?.id != null
                ? String(equipment.owner.id)
                : equipment.ownerId != null
                    ? String(equipment.ownerId)
                    : null;

        if (!isAdmin && equipmentOwnerId !== requesterId) {
            return res.status(403).send({ message: 'Forbidden: You do not own this equipment.' });
        }

        query.equipmentId = String(equipmentId);
    }

    // Role scoping: owners only read bookings for their own equipment,
    // customers only their own bookings, and admins may read anything.
    if (isAdmin) {
        if (ownerId) query.ownerId = String(ownerId);
    } else if (requesterRole === 'owner') {
        if (ownerId && String(ownerId) !== requesterId) {
            return res.status(403).send({ message: 'Forbidden: You can only read your own bookings.' });
        }
        query.ownerId = requesterId;
    } else {
        query.$or = [
            { userId: requesterId },
            { userEmail: req.user.email },
        ];
    }

    const result = await bookings.find(query).sort({ createdAt: -1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result);
});

/**
 * Updates one booking's lifecycle status.
 *
 * PATCH /bookings/:id/status  { "status": "Confirmed" }
 *
 * The client app enforces that the caller owns the booking's equipment before
 * calling this endpoint (the Express API itself has no auth layer).
 */
app.patch('/bookings/:id/status', verifyToken, async (req, res) => {
    const id = readText(req.params.id);
    const requestedStatus = readText(req.body?.status);

    if (!id) {
        return res.status(400).send({ message: 'Missing booking id.' });
    }

    if (!requestedStatus) {
        return res.status(400).send({ message: 'Missing booking status.' });
    }

    const status = BOOKING_STATUSES.find(
        (candidate) => candidate.toLowerCase() === requestedStatus.toLowerCase()
    );

    if (!status) {
        return res.status(400).send({
            message: `Invalid booking status. Use one of: ${BOOKING_STATUSES.join(', ')}.`,
        });
    }

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const existing = await bookings.findOne(filter);

    if (!existing) {
        return res.status(404).send({ message: 'Booking not found.' });
    }

    const role = String(req.user.role ?? '').toLowerCase();
    const requesterId = req.user._id.toString();
    const isAdmin = role === 'admin';
    let isEquipmentOwner = false;

    if (role === 'owner') {
        if (existing.ownerId != null && String(existing.ownerId) === requesterId) {
            isEquipmentOwner = true;
        } else if (existing.equipmentId) {
            const equipment = await findEquipmentById(String(existing.equipmentId));
            isEquipmentOwner = Boolean(equipment && isEquipmentOwner(equipment, req.user));
        }
    }

    if (!isAdmin && !isEquipmentOwner) {
        return res.status(403).send({
            message: 'Forbidden: You can only update bookings for your own equipment.',
        });
    }

    const update = { $set: { status, updatedAt: new Date().toISOString() } };
    const result = await bookings.updateOne(filter, update);

    if (result.matchedCount === 0) {
        return res.status(404).send({ message: 'Booking not found.' });
    }

    const booking = await bookings.findOne(filter);

    res.send({ success: true, booking });
});

// Booking totals:
//   GET /bookings/count                            -> scoped to the caller's role
//   GET /bookings/count?bookerId=<customer id>     -> admin/owner narrowing only
//   GET /bookings/count?email=<customer email>     -> admin/owner narrowing only
//   GET /bookings/count?bookerId=<id>&status=Pending
//
// `bookerId` is stored as `userId` on each booking, so it is accepted under
// several aliases and combined with `email`/`status` the same way GET /bookings
// combines its filters. Customers are always forced to their own bookings;
// owners are always forced to bookings for their own equipment; admins may use
// the optional filters against the full collection.
app.get('/bookings/count', verifyToken, async (req, res) => {
    const bookerId = firstQueryValue(
        readParam(
            req.query,
            'bookerId',
            'booker_id',
            'userId',
            'user_id',
            'customerId'
        )
    );
    const email = firstQueryValue(readParam(req.query, 'email', 'userEmail', 'user_email'));
    const status = firstQueryValue(readParam(req.query, 'status'));
    const ownerId = firstQueryValue(readParam(req.query, 'ownerId', 'owner_id'));

    const requesterId = req.user._id.toString();
    const requesterRole = String(req.user.role ?? '').toLowerCase();
    const isAdmin = requesterRole === 'admin';
    const isOwner = requesterRole === 'owner';

    const query = {};

    if (isAdmin) {
        const filters = [];

        if (bookerId) filters.push({ userId: String(bookerId) });
        if (email) filters.push({ userEmail: String(email) });

        if (filters.length === 1) {
            Object.assign(query, filters[0]);
        } else if (filters.length > 1) {
            query.$or = filters;
        }

        if (ownerId) query.ownerId = String(ownerId);
    } else if (isOwner) {
        query.ownerId = requesterId;

        const filters = [];

        if (bookerId) filters.push({ userId: String(bookerId) });
        if (email) filters.push({ userEmail: String(email) });

        if (filters.length === 1) {
            Object.assign(query, filters[0]);
        } else if (filters.length > 1) {
            query.$or = filters;
        }
    } else {
        // Customers only ever count their own bookings, regardless of any
        // bookerId/email/ownerId query parameters supplied by the client.
        query.$or = [
            { userId: requesterId },
            { userEmail: req.user.email },
        ];
    }

    if (status) {
        query.status = exactInsensitive(status);
    }

    const count = await bookings.countDocuments(query);

    res.set('Cache-Control', 'no-store');
    res.send({ count });
});

app.post('/bookings', verifyToken, verifyCustomer, async (req, res) => {
    const body = req.body ?? {};

    // The booker comes from the verified token, not the request body, so a
    // customer can't create bookings in another customer's name.
    const userId = req.user._id.toString();
    const userName = readText(req.user.name);
    const userEmail = readText(req.user.email);
    const equipmentId = readText(body.equipmentId);
    const startDate = toIsoDate(body.startDate);
    const endDate = toIsoDate(body.endDate);
    const contactNumber = readText(body.contactNumber);
    const deliveryAddress = readText(body.deliveryAddress);
    const notes = readText(body.notes);
    const quantity = Number(body.quantity);

    if (!userId || !userEmail) {
        return res.status(400).send({ message: 'Missing booking user information.' });
    }

    if (!equipmentId) {
        return res.status(400).send({ message: 'Missing equipment id.' });
    }

    if (!startDate || !endDate) {
        return res.status(400).send({
            message: 'Please choose a valid rental start and end date.',
        });
    }

    if (new Date(endDate) < new Date(startDate)) {
        return res.status(400).send({
            message: 'The rental end date must be on or after the start date.',
        });
    }

    if (!Number.isInteger(quantity) || quantity < 1) {
        return res.status(400).send({ message: 'Please request at least one unit.' });
    }

    if (!contactNumber || !deliveryAddress) {
        return res.status(400).send({
            message: 'Contact number and delivery address are required.',
        });
    }

    const equipment = await findEquipmentById(equipmentId);

    if (!equipment) {
        return res.status(404).send({ message: 'Equipment not found.' });
    }

    const equipmentStatus = String(equipment.status || '').toLowerCase();
    const availableQuantity = Number(equipment.quantity) || 0;

    if (equipmentStatus !== 'approved') {
        return res.status(404).send({
            message: 'This equipment is not available for booking.',
        });
    }

    if (quantity > availableQuantity) {
        return res.status(400).send({
            message: `Only ${availableQuantity} unit(s) of this equipment are available.`,
        });
    }

    const rentalUnits = countRentalUnits(
        startDate,
        endDate,
        equipment.rentalType
    );

    if (rentalUnits < 1) {
        return res.status(400).send({
            message: 'The rental end date must be on or after the start date.',
        });
    }

    const now = new Date().toISOString();
    const booking = {
        equipmentId: readText(equipment.id) || String(equipment._id),
        equipmentName: readText(equipment.name) || 'Equipment',
        equipmentImage: getFirstImageUrl(equipment.imageUrls) || undefined,
        equipmentCategory: readText(equipment.category) || undefined,
        equipmentBrand: readText(equipment.brand) || undefined,
        equipmentModel: readText(equipment.model) || undefined,

        userId,
        userName: userName || undefined,
        userEmail,
        contactNumber,
        deliveryAddress,

        ownerId: equipment.owner?.id != null ? String(equipment.owner.id) : undefined,
        ownerName: readText(equipment.owner?.name) || undefined,
        ownerEmail: readText(equipment.owner?.email) || undefined,
        companyName: getEquipmentCompanyName(equipment),

        rentalType: readText(equipment.rentalType) || 'Daily',
        pricePerUnit: Number(equipment.price) || 0,
        quantity,
        rentalUnits,
        startDate,
        endDate,
        totalAmount: calculateBookingTotal(equipment.price, quantity, rentalUnits),
        notes: notes || undefined,

        status: 'Pending',
        paymentStatus: 'Unpaid',
        createdAt: now,
        updatedAt: now,
    };

    const result = await bookings.insertOne(booking);

    res.status(201).send({
        success: true,
        bookingId: result.insertedId.toString(),
        data: booking,
    });
});

/**
 * Starts a Stripe Checkout Session for one unpaid booking.
 *
 * POST /bookings/:id/checkout  (customer bearer token)
 *
 * The amount always comes from the booking document saved on the server, never
 * from the request body, and the session metadata links the payment back to
 * the booking so the success page can verify and update it.
 */
app.post('/bookings/:id/checkout', verifyToken, verifyCustomer, async (req, res) => {
    const id = readText(req.params.id);

    if (!id) {
        return res.status(400).send({ success: false, message: 'Missing booking id.' });
    }

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const booking = await bookings.findOne(filter);

    if (!booking) {
        return res.status(404).send({
            success: false,
            code: 'NOT_FOUND',
            message: 'Booking not found.',
        });
    }

    if (!isBookingCustomer(booking, req.user)) {
        return res.status(403).send({
            success: false,
            code: 'FORBIDDEN',
            message: 'Forbidden: You can only pay for your own bookings.',
        });
    }

    if (String(booking.paymentStatus || '').toLowerCase() === 'paid') {
        return res.status(409).send({
            success: false,
            code: 'ALREADY_PAID',
            message: 'This booking has already been paid.',
            bookingId: booking._id.toString(),
        });
    }

    const lifecycle = String(booking.status || '').toLowerCase();

    if (lifecycle === 'cancelled' || lifecycle === 'rejected') {
        return res.status(400).send({
            success: false,
            message: `This booking is ${booking.status} and can no longer be paid.`,
        });
    }

    const amountMinor = toMinorUnits(booking.totalAmount);

    if (!Number.isInteger(amountMinor) || amountMinor <= 0) {
        return res.status(400).send({
            success: false,
            message: 'This booking has no payable amount.',
        });
    }

    const bookingId = booking._id.toString();
    const userId = req.user._id.toString();
    const equipmentName = readText(booking.equipmentName) || 'Equipment rental';
    const rentalType = readText(booking.rentalType) || 'Daily';
    const startLabel = readText(String(booking.startDate ?? '')).slice(0, 10);
    const endLabel = readText(String(booking.endDate ?? '')).slice(0, 10);
    const descriptionParts = [
        `${booking.quantity || 1} unit(s)`,
        `${rentalType} rental`,
    ];

    if (startLabel && endLabel) descriptionParts.push(`${startLabel} to ${endLabel}`);

    const clientBaseUrl = getClientBaseUrl(req);

    try {
        const checkoutSession = await stripe.checkout.sessions.create({
            mode: 'payment',
            allowed_payment_method_types: ['card'],
            customer_email: readText(req.user.email) || readText(booking.userEmail) || undefined,
            client_reference_id: bookingId,
            line_items: [
                {
                    quantity: 1,
                    price_data: {
                        currency: STRIPE_CURRENCY,
                        unit_amount: amountMinor,
                        product_data: {
                            name: `${equipmentName} rental`,
                            description: descriptionParts.join(' · '),
                        },
                    },
                },
            ],
            metadata: {
                bookingId,
                userId,
                equipmentId: readText(String(booking.equipmentId ?? '')),
            },
            payment_intent_data: {
                metadata: {
                    bookingId,
                    userId,
                },
            },
            success_url: `${clientBaseUrl}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
            cancel_url: `${clientBaseUrl}/payment?bookingId=${encodeURIComponent(bookingId)}&canceled=1`,
        });

        if (!checkoutSession.url) {
            return res.status(502).send({
                success: false,
                message: 'Stripe did not return a checkout URL. Please try again.',
            });
        }

        res.status(201).send({
            success: true,
            bookingId,
            sessionId: checkoutSession.id,
            url: checkoutSession.url,
            amount: amountMinor,
            currency: STRIPE_CURRENCY,
        });
    } catch (error) {
        console.error('Stripe checkout session creation failed:', error.message);
        return res.status(502).send({
            success: false,
            message: 'Could not start Stripe checkout. Please try again.',
        });
    }
});

/**
 * Payment status lookup used by the client to enforce "pay only once".
 *
 * Requires a signed-in user. Customers only ever see their own payments;
 * admins may optionally narrow the lookup with `?userId=<id>&email=<email>`.
 */
app.get('/payments/status', verifyToken, async (req, res) => {
    const requesterId = req.user._id.toString();
    const role = String(req.user.role ?? '').toLowerCase();
    const isAdmin = role === 'admin';
    const userId = isAdmin ? readText(req.query?.userId) : requesterId;
    const email = isAdmin ? readText(req.query?.email) : readText(req.user.email);

    const customerFilters = [];

    if (userId) customerFilters.push({ userId });
    if (email) customerFilters.push({ customerEmail: exactInsensitive(email) });

    const query = { paymentStatus: 'paid' };

    if (customerFilters.length === 1) {
        Object.assign(query, customerFilters[0]);
    } else if (customerFilters.length > 1) {
        query.$or = customerFilters;
    }

    const payment = await payments.findOne(query, { sort: { updatedAt: -1 } });

    res.set('Cache-Control', 'no-store');
    res.send({ paid: Boolean(payment), payment: payment ?? null });
});

/**
 * Verifies a paid Stripe Checkout Session for a booking.
 *
 * POST /payments/checkout-verify  { "sessionId": "cs_..." }
 *
 * The signed-in customer must own the booking, the paid amount/currency must
 * match the booking total, and the transaction is recorded in `payments` while
 * the booking is marked Paid. Safe to call repeatedly (idempotent).
 */
app.post('/payments/checkout-verify', verifyToken, async (req, res) => {
    const sessionId = readText(req.body?.sessionId ?? req.body?.session_id);

    if (!sessionId) {
        return res.status(400).send({ success: false, message: 'Session ID is required.' });
    }

    let checkout;

    try {
        checkout = await stripe.checkout.sessions.retrieve(sessionId, {
            expand: ['line_items', 'payment_intent'],
        });
    } catch (error) {
        console.error('Stripe checkout session lookup failed:', error.message);
        return res.status(404).send({ success: false, message: 'Checkout session not found.' });
    }

    const requesterId = req.user._id.toString();
    const role = String(req.user.role ?? '').toLowerCase();
    const isAdmin = role === 'admin';
    const bookingIdValue = readText(
        checkout.metadata?.bookingId ?? checkout.client_reference_id
    );
    const sessionUserId = readText(checkout.metadata?.userId);

    if (!bookingIdValue) {
        return res.status(400).send({
            success: false,
            message: 'This checkout session is not linked to a booking.',
        });
    }

    if (sessionUserId && sessionUserId !== requesterId && !isAdmin) {
        return res.status(403).send({
            success: false,
            message: 'Forbidden: This checkout session belongs to another customer.',
        });
    }

    const bookingFilter = ObjectId.isValid(bookingIdValue)
        ? { _id: new ObjectId(bookingIdValue) }
        : { _id: bookingIdValue };
    const booking = await bookings.findOne(bookingFilter);

    if (!booking) {
        return res.status(404).send({
            success: false,
            message: 'Booking not found for this checkout session.',
        });
    }

    if (!isBookingCustomer(booking, req.user) && !isAdmin) {
        return res.status(403).send({
            success: false,
            message: 'Forbidden: You can only verify payments for your own bookings.',
        });
    }

    if (checkout.status !== 'complete' || checkout.payment_status !== 'paid') {
        return res.send({
            success: false,
            paid: false,
            alreadyVerified: false,
            payment: null,
            booking: null,
            message: 'Payment not completed.',
            paymentStatus: checkout.payment_status,
        });
    }

    const expectedAmountMinor = toMinorUnits(booking.totalAmount);
    const paidAmountMinor = Number(checkout.amount_total);
    const paidCurrency = String(checkout.currency || '').toLowerCase();

    if (paidAmountMinor !== expectedAmountMinor || paidCurrency !== STRIPE_CURRENCY) {
        return res.status(400).send({
            success: false,
            paid: false,
            message: 'The paid amount does not match this booking total.',
        });
    }

    const bookingId = booking._id.toString();
    const paymentIntentId =
        typeof checkout.payment_intent === 'string'
            ? checkout.payment_intent
            : checkout.payment_intent?.id ?? null;

    const now = new Date().toISOString();
    const existing = await payments.findOne({ sessionId: checkout.id });
    const alreadyVerified = Boolean(existing);

    const payment = {
        sessionId: checkout.id,
        paymentIntentId,
        bookingId,
        status: checkout.status,
        paymentStatus: checkout.payment_status,
        amountTotal: paidAmountMinor,
        currency: paidCurrency,
        customerEmail:
            checkout.customer_details?.email ?? checkout.customer_email ?? null,
        userId: sessionUserId || requesterId,
        lineItems: (checkout.line_items?.data ?? []).map((item) => ({
            description: item.description,
            quantity: item.quantity,
            amountTotal: item.amount_total,
        })),
        updatedAt: now,
    };

    await payments.updateOne(
        { sessionId: checkout.id },
        { $set: payment, $setOnInsert: { createdAt: existing?.createdAt ?? now } },
        { upsert: true }
    );

    const transactionId = paymentIntentId || checkout.id;

    await bookings.updateOne(bookingFilter, {
        $set: {
            paymentStatus: 'Paid',
            paymentMethod: 'Stripe',
            transactionId,
            checkoutSessionId: checkout.id,
            paidAt: booking.paidAt ?? now,
            updatedAt: now,
        },
    });

    const updatedBooking = await bookings.findOne(bookingFilter);

    res.send({
        success: true,
        paid: true,
        alreadyVerified,
        payment: { ...payment, createdAt: existing?.createdAt ?? now },
        booking: updatedBooking,
    });
});

app.use((req, res) => {
    res.status(404).send({ message: `Route not found: ${req.method} ${req.originalUrl}` });
});

// Express 5 forwards rejected async handlers here.
app.use((err, req, res, next) => {
    console.error('RentalHub API error:', err);
    res.status(500).send({ message: 'Internal server error.' });
});

app.listen(port, () => {
    console.log(`RentalHub server is running on port ${port}`);
});

// Required when deploying the API to Vercel.
export default app;
