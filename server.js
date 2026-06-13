require("dotenv").config();

const cors = require("cors");
const express = require("express");
const jwt = require("jsonwebtoken");
const https = require("https");
const fs = require("fs");
const rateLimit = require("express-rate-limit");


const app = express();

app.set("trust proxy", 1);

const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: 7,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => {
        const sessionId =
            req.get("x-session-id") ||
            req.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
            req.ip ||
            "anonymous";

        return `session:${sessionId}:${req.path}`;
    },
    message: {
        message: "Qua nhieu yeu cau, vui long thu lai sau 1 phut"
    }
});

app.use(express.json());
app.use(cors());
app.use(limiter);

const SECRET_KEY = process.env.SECRET_KEY;

app.get("/", (req, res) => {
    res.send("API dang chay...");
});

app.post("/oauth/token", (req, res) => {

    const { client_id, client_secret } = req.body;

    if(client_id === "bank_app" && client_secret === "123456") {

        const access_token = jwt.sign(
            {
                client_id,
                scope: "payment:write"
            },
            SECRET_KEY,
            { expiresIn: "1h" }
        );

        return res.json({
            access_token,
            token_type: "Bearer",
            expires_in: 3600
        });
    }

    res.status(401).json({
        message: "Thong tin dang nhap cua khach hang khong hop le"
    });
});

function requireScope(scope) {

    return (req, res, next) => {

        const scopes = (req.user.scope || "").split(" ");

        if(!scopes.includes(scope)) {

            return res.status(403).json({
                message: "Thieu quyen truy cap"
            });
        }

        next();
    };
}

function verifyToken(req, res, next) {

    const authHeader = req.headers["authorization"];

    if(!authHeader) {
        return res.status(401).json({
            message: "Token khong duoc cung cap"
        });
    }

    const parts = authHeader.split(" ");

if(parts.length !== 2 || parts[0] !== "Bearer") {

    return res.status(401).json({
        message: "Authorization header khong hop le"
    });
}

const token = parts[1];

    jwt.verify(token, SECRET_KEY, (err, decoded) => {

        if(err) {
            return res.status(403).json({
                message: "Token khong hop le"
            });
        }

        req.user = decoded;

        next();
    });
}

app.post(
    "/payment",
    verifyToken,
    requireScope("payment:write"),
    (req, res) => {

        const { amount } = req.body;

        if(!amount || amount <= 0) {

            return res.status(400).json({
                message: "So tien khong hop le"
            });
        }

        res.json({
            message: "Thanh toan thanh cong",
            amount,
            client: req.user.client_id
        });
});

app.get("/profile", verifyToken, (req, res) => {

    res.json({
        message: "Thong tin nguoi dung",
        user: req.user
    });

});

app.get("/error", (req, res, next) => {

    next(new Error("Test error"));

});

app.use((err, req, res, next) => {

    console.error(err.stack);

    res.status(500).json({
        message: "Loi he thong"
    });

});


https.createServer({
    key: fs.readFileSync("key.pem"),
    cert: fs.readFileSync("cert.pem")
}, app).listen(3000, () => {
    console.log("HTTPS Server dang chay tren port 3000");
});
    