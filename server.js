/*
=========================================================
 MSS STORE — SINGLE FILE BACKEND
 Node.js + Express + Firebase Admin + Multer

 Features:
 - Firebase ID Token authentication
 - Developer app submission
 - APK upload
 - Single HTML upload
 - App icon upload
 - Firebase Realtime Database
 - Developer's own apps
 - Protected routes
 - File validation
 - Pending approval workflow
 - Admin-ready architecture
=========================================================
*/

require("dotenv").config();

const express = require("express");
const cors = require("cors");
const multer = require("multer");
const admin = require("firebase-admin");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");


/* =====================================================
   APP CONFIG
===================================================== */

const app = express();

const PORT =
    process.env.PORT || 10000;


/* =====================================================
   FIREBASE ADMIN
===================================================== */

if (
    !process.env.FIREBASE_PROJECT_ID ||
    !process.env.FIREBASE_CLIENT_EMAIL ||
    !process.env.FIREBASE_PRIVATE_KEY
) {
    console.error(
        "Missing Firebase environment variables."
    );

    process.exit(1);
}


const privateKey =
    process.env.FIREBASE_PRIVATE_KEY
        .replace(/\\n/g, "\n");


admin.initializeApp({

    credential:
        admin.credential.cert({

            projectId:
                process.env.FIREBASE_PROJECT_ID,

            clientEmail:
                process.env.FIREBASE_CLIENT_EMAIL,

            privateKey:
                privateKey

        }),

    databaseURL:
        process.env.FIREBASE_DATABASE_URL ||
        `https://${process.env.FIREBASE_PROJECT_ID}-default-rtdb.firebaseio.com`

});


const db =
    admin.database();


/* =====================================================
   MIDDLEWARE
===================================================== */

app.use(
    cors({
        origin: true,
        credentials: false
    })
);


app.use(
    express.json({
        limit: "2mb"
    })
);


app.use(
    express.urlencoded({
        extended: true,
        limit: "2mb"
    })
);


/* =====================================================
   UPLOAD DIRECTORIES
===================================================== */

const UPLOAD_ROOT =
    path.join(
        __dirname,
        "uploads"
    );


const APK_DIR =
    path.join(
        UPLOAD_ROOT,
        "apk"
    );


const HTML_DIR =
    path.join(
        UPLOAD_ROOT,
        "html"
    );


const ICON_DIR =
    path.join(
        UPLOAD_ROOT,
        "icons"
    );


[
    UPLOAD_ROOT,
    APK_DIR,
    HTML_DIR,
    ICON_DIR
].forEach(
    directory => {

        fs.mkdirSync(
            directory,
            {
                recursive: true
            }
        );

    }
);


/* =====================================================
   STATIC FILES
===================================================== */

app.use(
    "/uploads",
    express.static(
        UPLOAD_ROOT,
        {
            index: false,
            dotfiles: "deny"
        }
    )
);


/* =====================================================
   FILE SIZE LIMITS
===================================================== */

const MAX_APK_SIZE =
    100 * 1024 * 1024;

const MAX_HTML_SIZE =
    2 * 1024 * 1024;

const MAX_ICON_SIZE =
    5 * 1024 * 1024;


/* =====================================================
   FILE STORAGE
===================================================== */

const storage =
    multer.diskStorage({

        destination:
            function (
                req,
                file,
                callback
            ) {

                if (
                    file.fieldname === "apk"
                ) {

                    return callback(
                        null,
                        APK_DIR
                    );

                }


                if (
                    file.fieldname === "html"
                ) {

                    return callback(
                        null,
                        HTML_DIR
                    );

                }


                if (
                    file.fieldname === "icon"
                ) {

                    return callback(
                        null,
                        ICON_DIR
                    );

                }


                callback(
                    new Error(
                        "Unsupported upload field."
                    )
                );

            },


        filename:
            function (
                req,
                file,
                callback
            ) {

                const random =
                    crypto
                        .randomBytes(16)
                        .toString("hex");


                const extension =
                    path
                        .extname(
                            file.originalname
                        )
                        .toLowerCase();


                const filename =
                    `${Date.now()}-${random}${extension}`;


                callback(
                    null,
                    filename
                );

            }

    });


/* =====================================================
   FILE FILTER
===================================================== */

function fileFilter(
    req,
    file,
    callback
) {

    const extension =
        path
            .extname(
                file.originalname
            )
            .toLowerCase();


    /*
    -------------------------
    APK
    -------------------------
    */

    if (
        file.fieldname === "apk"
    ) {

        if (
            extension !== ".apk"
        ) {

            return callback(
                new Error(
                    "Only APK files are allowed."
                )
            );

        }

        return callback(
            null,
            true
        );

    }


    /*
    -------------------------
    HTML
    -------------------------
    */

    if (
        file.fieldname === "html"
    ) {

        if (
            extension !== ".html" &&
            extension !== ".htm"
        ) {

            return callback(
                new Error(
                    "Only HTML files are allowed."
                )
            );

        }

        return callback(
            null,
            true
        );

    }


    /*
    -------------------------
    ICON
    -------------------------
    */

    if (
        file.fieldname === "icon"
    ) {

        const allowed =
            [
                ".png",
                ".jpg",
                ".jpeg",
                ".webp"
            ];


        if (
            !allowed.includes(
                extension
            )
        ) {

            return callback(
                new Error(
                    "Only PNG, JPG, JPEG or WEBP icons are allowed."
                )
            );

        }


        return callback(
            null,
            true
        );

    }


    callback(
        new Error(
            "Unsupported file type."
        )
    );

}


/* =====================================================
   MULTER
===================================================== */

const upload =
    multer({

        storage:

            storage,

        fileFilter:

            fileFilter,

        limits: {

            files: 3,

            fieldSize:
                100 * 1024,

            fileSize:
                MAX_APK_SIZE

        }

    });


/* =====================================================
   AUTHENTICATION MIDDLEWARE
===================================================== */

async function requireAuth(
    req,
    res,
    next
) {

    try {

        const authorization =
            req.headers.authorization ||
            "";


        if (
            !authorization
                .startsWith("Bearer ")
        ) {

            return res.status(401).json({

                success:
                    false,

                message:
                    "Authentication token required."

            });

        }


        const token =
            authorization
                .substring(7)
                .trim();


        if (!token) {

            return res.status(401).json({

                success:
                    false,

                message:
                    "Invalid authentication token."

            });

        }


        const decoded =
            await admin
                .auth()
                .verifyIdToken(
                    token
                );


        req.user =
            decoded;


        next();


    } catch (error) {

        console.error(
            "Authentication error:",
            error.message
        );


        return res.status(401).json({

            success:
                false,

            message:
                "Invalid or expired authentication token."

        });

    }

}


/* =====================================================
   HELPER — PUBLIC FILE URL
===================================================== */

function getPublicFileUrl(
    req,
    folder,
    filename
) {

    const forwardedProtocol =
        req.headers[
            "x-forwarded-proto"
        ];


    const protocol =
        forwardedProtocol ||
        req.protocol;


    const host =
        req.get("host");


    return (
        `${protocol}://${host}` +
        `/uploads/${folder}/` +
        `${encodeURIComponent(filename)}`
    );

}


/* =====================================================
   HELPER — REMOVE FILE
===================================================== */

function removeFile(
    filePath
) {

    try {

        if (
            filePath &&
            fs.existsSync(filePath)
        ) {

            fs.unlinkSync(
                filePath
            );

        }

    } catch (error) {

        console.error(
            "File cleanup error:",
            error.message
        );

    }

}


/* =====================================================
   HEALTH
===================================================== */

app.get(
    "/",
    (req, res) => {

        res.json({

            success:
                true,

            service:
                "MSS Store API",

            status:
                "online",

            version:
                "1.0.0"

        });

    }
);


app.get(
    "/api/health",
    (req, res) => {

        res.json({

            success:
                true,

            message:
                "MSS Store backend is running."

        });

    }
);


/* =====================================================
   DEVELOPER PROFILE
=====================================================

GET /api/developer/me

Requires:
Authorization: Bearer FIREBASE_ID_TOKEN
===================================================== */

app.get(
    "/api/developer/me",
    requireAuth,
    async (req, res) => {

        try {

            const snapshot =
                await db
                    .ref(
                        `developers/${req.user.uid}`
                    )
                    .once("value");


            if (
                !snapshot.exists()
            ) {

                return res.json({

                    success:
                        true,

                    developer: {

                        uid:
                            req.user.uid,

                        name:
                            req.user.name ||
                            req.user.email
                                ?.split("@")[0] ||
                            "Developer",

                        email:
                            req.user.email ||
                            "",

                        role:
                            "developer",

                        status:
                            "active"

                    }

                });

            }


            res.json({

                success:
                    true,

                developer:
                    snapshot.val()

            });


        } catch (error) {

            console.error(
                error
            );


            res.status(500).json({

                success:
                    false,

                message:
                    "Could not load developer profile."

            });

        }

    }
);


/* =====================================================
   SUBMIT APP
=====================================================

POST /api/apps

multipart/form-data

Fields:

name
description
category
version
appType

Files:

icon
apk
html

Authorization:

Bearer FIREBASE_ID_TOKEN
===================================================== */

app.post(
    "/api/apps",
    requireAuth,
    (req, res) => {

        upload.fields([

            {
                name:
                    "apk",

                maxCount:
                    1
            },

            {
                name:
                    "html",

                maxCount:
                    1
            },

            {
                name:
                    "icon",

                maxCount:
                    1
            }

        ])(
            req,
            res,
            async function (
                uploadError
            ) {

                /*
                -----------------------------
                Upload error
                -----------------------------
                */

                if (
                    uploadError
                ) {

                    console.error(
                        uploadError
                    );


                    return res.status(400).json({

                        success:
                            false,

                        message:
                            uploadError.message ||
                            "File upload failed."

                    });

                }


                try {

                    const {
                        name,
                        description,
                        category,
                        version,
                        appType
                    } = req.body;


                    /*
                    -----------------------------
                    Required fields
                    -----------------------------
                    */

                    if (
                        !name ||
                        !description ||
                        !category ||
                        !version ||
                        !appType
                    ) {

                        return res.status(400).json({

                            success:
                                false,

                            message:
                                "All required fields must be provided."

                        });

                    }


                    /*
                    -----------------------------
                    Validate app type
                    -----------------------------
                    */

                    const validTypes =
                        [
                            "apk",
                            "html",
                            "both"
                        ];


                    if (
                        !validTypes.includes(
                            appType
                        )
                    ) {

                        return res.status(400).json({

                            success:
                                false,

                            message:
                                "Invalid app type."

                        });

                    }


                    const files =
                        req.files || {};


                    const apk =
                        files.apk?.[0] ||
                        null;


                    const html =
                        files.html?.[0] ||
                        null;


                    const icon =
                        files.icon?.[0] ||
                        null;


                    /*
                    -----------------------------
                    Icon required
                    -----------------------------
                    */

                    if (!icon) {

                        return res.status(400).json({

                            success:
                                false,

                            message:
                                "App icon is required."

                        });

                    }


                    /*
                    -----------------------------
                    APK required
                    -----------------------------
                    */

                    if (
                        (
                            appType === "apk" ||
                            appType === "both"
                        ) &&
                        !apk
                    ) {

                        removeFile(
                            icon?.path
                        );


                        return res.status(400).json({

                            success:
                                false,

                            message:
                                "APK file is required."

                        });

                    }


                    /*
                    -----------------------------
                    HTML required
                    -----------------------------
                    */

                    if (
                        (
                            appType === "html" ||
                            appType === "both"
                        ) &&
                        !html
                    ) {

                        removeFile(
                            icon?.path
                        );

                        removeFile(
                            apk?.path
                        );


                        return res.status(400).json({

                            success:
                                false,

                            message:
                                "HTML file is required."

                        });

                    }


                    /*
                    -----------------------------
                    Create database reference
                    -----------------------------
                    */

                    const appRef =
                        db
                            .ref("apps")
                            .push();


                    const appId =
                        appRef.key;


                    /*
                    -----------------------------
                    Developer name
                    -----------------------------
                    */

                    let developerName =
                        req.user.name ||
                        req.user.email ||
                        "Developer";


                    const developerSnapshot =
                        await db
                            .ref(
                                `developers/${req.user.uid}`
                            )
                            .once("value");


                    if (
                        developerSnapshot.exists()
                    ) {

                        const developerData =
                            developerSnapshot.val();


                        developerName =
                            developerData.name ||
                            developerName;

                    }


                    /*
                    -----------------------------
                    App data
                    -----------------------------
                    */

                    const appData = {

                        id:
                            appId,

                        name:
                            String(name)
                                .trim()
                                .substring(
                                    0,
                                    100
                                ),

                        description:
                            String(description)
                                .trim()
                                .substring(
                                    0,
                                    5000
                                ),

                        category:
                            String(category)
                                .trim()
                                .substring(
                                    0,
                                    100
                                ),

                        version:
                            String(version)
                                .trim()
                                .substring(
                                    0,
                                    50
                                ),

                        appType:
                            appType,

                        iconUrl:
                            getPublicFileUrl(
                                req,
                                "icons",
                                icon.filename
                            ),

                        apkUrl:
                            apk
                                ? getPublicFileUrl(
                                    req,
                                    "apk",
                                    apk.filename
                                )
                                : "",

                        htmlUrl:
                            html
                                ? getPublicFileUrl(
                                    req,
                                    "html",
                                    html.filename
                                )
                                : "",

                        developerId:
                            req.user.uid,

                        developerName:
                            developerName,

                        status:
                            "pending",

                        rejectionReason:
                            "",

                        featured:
                            false,

                        downloadCount:
                            0,

                        averageRating:
                            0,

                        reviewCount:
                            0,

                        createdAt:
                            admin
                                .database
                                .ServerValue
                                .TIMESTAMP,

                        updatedAt:
                            admin
                                .database
                                .ServerValue
                                .TIMESTAMP

                    };


                    /*
                    -----------------------------
                    Save
                    -----------------------------
                    */

                    await appRef.set(
                        appData
                    );


                    /*
                    -----------------------------
                    Success
                    -----------------------------
                    */

                    return res.status(201).json({

                        success:
                            true,

                        message:
                            "App submitted successfully. Waiting for admin approval.",

                        app:
                            appData

                    });


                } catch (error) {

                    console.error(
                        "Database error:",
                        error
                    );


                    /*
                    -----------------------------
                    Cleanup uploaded files
                    -----------------------------
                    */

                    const files =
                        req.files || {};


                    files.icon?.forEach(
                        file =>
                            removeFile(
                                file.path
                            )
                    );


                    files.apk?.forEach(
                        file =>
                            removeFile(
                                file.path
                            )
                    );


                    files.html?.forEach(
                        file =>
                            removeFile(
                                file.path
                            )
                    );


                    return res.status(500).json({

                        success:
                            false,

                        message:
                            "Could not save application."

                    });

                }

            }
        );

    }
);


/* =====================================================
   GET MY APPS
=====================================================

GET /api/apps/mine

Returns only apps belonging to authenticated developer.
===================================================== */

app.get(
    "/api/apps/mine",
    requireAuth,
    async (req, res) => {

        try {

            const snapshot =
                await db
                    .ref("apps")
                    .orderByChild(
                        "developerId"
                    )
                    .equalTo(
                        req.user.uid
                    )
                    .once("value");


            const apps = [];


            snapshot.forEach(
                child => {

                    apps.push({

                        id:
                            child.key,

                        ...child.val()

                    });

                }
            );


            apps.sort(
                (
                    a,
                    b
                ) => {

                    return (
                        Number(
                            b.createdAt ||
                            0
                        ) -
                        Number(
                            a.createdAt ||
                            0
                        )
                    );

                }
            );


            res.json({

                success:
                    true,

                apps:
                    apps

            });


        } catch (error) {

            console.error(
                error
            );


            res.status(500).json({

                success:
                    false,

                message:
                    "Could not load applications."

            });

        }

    }
);


/* =====================================================
   GET MY SINGLE APP
=====================================================

GET /api/apps/:id

Developer can only access own app.
===================================================== */

app.get(
    "/api/apps/:id",
    requireAuth,
    async (req, res) => {

        try {

            const snapshot =
                await db
                    .ref(
                        `apps/${req.params.id}`
                    )
                    .once("value");


            if (
                !snapshot.exists()
            ) {

                return res.status(404).json({

                    success:
                        false,

                    message:
                        "App not found."

                });

            }


            const appData =
                snapshot.val();


            /*
            -----------------------------
            Ownership check
            -----------------------------
            */

            if (
                appData.developerId !==
                req.user.uid
            ) {

                return res.status(403).json({

                    success:
                        false,

                    message:
                        "You do not have permission to access this app."

                });

            }


            res.json({

                success:
                    true,

                app: {

                    id:
                        req.params.id,

                    ...appData

                }

            });


        } catch (error) {

            console.error(
                error
            );


            res.status(500).json({

                success:
                    false,

                message:
                    "Could not load application."

            });

        }

    }
);


/* =====================================================
   PUBLIC APPROVED APPS
=====================================================

GET /api/public/apps

Only approved apps are returned.

Useful for index.html later.
===================================================== */

app.get(
    "/api/public/apps",
    async (req, res) => {

        try {

            const snapshot =
                await db
                    .ref("apps")
                    .orderByChild(
                        "status"
                    )
                    .equalTo(
                        "approved"
                    )
                    .once("value");


            const apps = [];


            snapshot.forEach(
                child => {

                    apps.push({

                        id:
                            child.key,

                        ...child.val()

                    });

                }
            );


            apps.sort(
                (
                    a,
                    b
                ) => {

                    return (
                        Number(
                            b.createdAt ||
                            0
                        ) -
                        Number(
                            a.createdAt ||
                            0
                        )
                    );

                }
            );


            res.json({

                success:
                    true,

                apps:
                    apps

            });


        } catch (error) {

            console.error(
                error
            );


            res.status(500).json({

                success:
                    false,

                message:
                    "Could not load public apps."

            });

        }

    }
);


/* =====================================================
   PUBLIC SINGLE APPROVED APP
===================================================== */

app.get(
    "/api/public/apps/:id",
    async (req, res) => {

        try {

            const snapshot =
                await db
                    .ref(
                        `apps/${req.params.id}`
                    )
                    .once("value");


            if (
                !snapshot.exists()
            ) {

                return res.status(404).json({

                    success:
                        false,

                    message:
                        "App not found."

                });

            }


            const appData =
                snapshot.val();


            /*
            Only approved apps
            */

            if (
                appData.status !==
                "approved"
            ) {

                return res.status(404).json({

                    success:
                        false,

                    message:
                        "App is not publicly available."

                });

            }


            res.json({

                success:
                    true,

                app: {

                    id:
                        req.params.id,

                    ...appData

                }

            });


        } catch (error) {

            console.error(
                error
            );


            res.status(500).json({

                success:
                    false,

                message:
                    "Could not load application."

            });

        }

    }
);


/* =====================================================
   DOWNLOAD COUNTER
=====================================================

POST /api/public/apps/:id/download

Only approved apps.

This increments downloadCount atomically.
===================================================== */

app.post(
    "/api/public/apps/:id/download",
    async (req, res) => {

        try {

            const ref =
                db.ref(
                    `apps/${req.params.id}`
                );


            const snapshot =
                await ref.once(
                    "value"
                );


            if (
                !snapshot.exists()
            ) {

                return res.status(404).json({

                    success:
                        false,

                    message:
                        "App not found."

                });

            }


            const appData =
                snapshot.val();


            if (
                appData.status !==
                "approved"
            ) {

                return res.status(403).json({

                    success:
                        false,

                    message:
                        "App is not approved."

                });

            }


            await ref
                .child(
                    "downloadCount"
                )
                .transaction(
                    current =>
                        Number(
                            current || 0
                        ) + 1
                );


            res.json({

                success:
                    true

            });


        } catch (error) {

            console.error(
                error
            );


            res.status(500).json({

                success:
                    false,

                message:
                    "Could not update download count."

            });

        }

    }
);


/* =====================================================
   ADMIN-READY FUNCTIONS
=====================================================

Admin routes intentionally not exposed yet.

Later:

POST /api/admin/apps/:id/approve
POST /api/admin/apps/:id/reject

will be added here.

IMPORTANT:
Admin authentication must be checked server-side.
Do NOT trust a frontend "admin=true" flag.
===================================================== */


/* =====================================================
   404
===================================================== */

app.use(
    (req, res) => {

        res.status(404).json({

            success:
                false,

            message:
                "Endpoint not found."

        });

    }
);


/* =====================================================
   ERROR HANDLER
===================================================== */

app.use(
    (
        error,
        req,
        res,
        next
    ) => {

        console.error(
            "Server error:",
            error
        );


        if (
            error.code ===
            "LIMIT_FILE_SIZE"
        ) {

            return res.status(413).json({

                success:
                    false,

                message:
                    "Uploaded file is too large."

            });

        }


        res.status(
            error.status || 500
        ).json({

            success:
                false,

            message:
                error.message ||
                "Internal server error."

        });

    }
);


/* =====================================================
   START SERVER
===================================================== */

app.listen(
    PORT,
    "0.0.0.0",
    () => {

        console.log(
            "======================================"
        );

        console.log(
            "MSS Store API"
        );

        console.log(
            `Server running on port ${PORT}`
        );

        console.log(
            "======================================"
        );

    }
);