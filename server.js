const express=require("express");
const path=require("path");
const Database=require("better-sqlite3");
const bcrypt=require("bcryptjs");
const jwt=require("jsonwebtoken");
const multer=require("multer");
const cors=require("cors");
const fs=require("fs");

const app=express();
const PORT=process.env.PORT||3000;
const JWT_SECRET=process.env.JWT_SECRET||"HAMMER_CHANGE_THIS_SECRET";

const db=new Database(path.join(__dirname,"hammer.db"));
db.pragma("foreign_keys = ON");

const uploadDir=path.join(__dirname,"public","uploads");
fs.mkdirSync(uploadDir,{recursive:true});

const upload=multer({dest:uploadDir});

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({extended:true}));
app.use("/uploads",express.static(uploadDir));
app.use(express.static(path.join(__dirname,"public")));

db.exec(`
CREATE TABLE IF NOT EXISTS users(
id INTEGER PRIMARY KEY AUTOINCREMENT,
name TEXT NOT NULL,
username TEXT UNIQUE NOT NULL,
password_hash TEXT NOT NULL,
role TEXT NOT NULL DEFAULT 'employee',
active INTEGER NOT NULL DEFAULT 1,
created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS products(
id INTEGER PRIMARY KEY AUTOINCREMENT,
name TEXT NOT NULL,
code TEXT UNIQUE NOT NULL,
buy_price REAL NOT NULL,
sell_price REAL NOT NULL,
quantity INTEGER NOT NULL DEFAULT 0,
category TEXT NOT NULL,
image TEXT,
description TEXT,
created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS orders(
id INTEGER PRIMARY KEY AUTOINCREMENT,
customer_name TEXT NOT NULL,
phone TEXT NOT NULL,
address TEXT NOT NULL,
payment TEXT NOT NULL,
transaction_number TEXT,
status TEXT NOT NULL DEFAULT 'new',
total REAL NOT NULL,
created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS order_items(
id INTEGER PRIMARY KEY AUTOINCREMENT,
order_id INTEGER NOT NULL,
product_id INTEGER NOT NULL,
product_name TEXT NOT NULL,
price REAL NOT NULL,
quantity INTEGER NOT NULL,
buy_price REAL NOT NULL,
FOREIGN KEY(order_id) REFERENCES orders(id),
FOREIGN KEY(product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS purchases(
id INTEGER PRIMARY KEY AUTOINCREMENT,
product_id INTEGER NOT NULL,
quantity INTEGER NOT NULL,
total REAL NOT NULL,
created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
FOREIGN KEY(product_id) REFERENCES products(id)
);
`);

function auth(req,res,next){
    const header=req.headers.authorization||"";

    if(!header.startsWith("Bearer ")){
        return res.status(401).json({error:"غير مصرح"});
    }

    try{
        req.user=jwt.verify(
            header.slice(7),
            JWT_SECRET
        );

        next();
    }catch{
        res.status(401).json({
            error:"انتهت الجلسة"
        });
    }
}

function adminOnly(req,res,next){
    if(req.user.role!=="admin"){
        return res.status(403).json({
            error:"هذه العملية للمدير فقط"
        });
    }

    next();
}

function employeeOrAdmin(req,res,next){
    if(
        req.user.role!=="admin" &&
        req.user.role!=="employee"
    ){
        return res.status(403).json({
            error:"ليس لديك صلاحية"
        });
    }

    next();
}

function createToken(user){
    return jwt.sign(
        {
            id:user.id,
            name:user.name,
            username:user.username,
            role:user.role
        },
        JWT_SECRET,
        {expiresIn:"7d"}
    );
}

app.post("/api/auth/register",(req,res)=>{
    try{
        const name=String(req.body.name||"").trim();
        const username=String(req.body.username||"").trim().toLowerCase();
        const password=String(req.body.password||"");

        if(!name||!username||!password){
            return res.status(400).json({error:"أكمل جميع البيانات"});
        }

        if(name.length<2){
            return res.status(400).json({error:"الاسم قصير جدًا"});
        }

        if(!/^[a-zA-Z0-9_.-]{3,30}$/.test(username)){
            return res.status(400).json({error:"اسم المستخدم يجب أن يكون 3 إلى 30 حرفًا أو رقمًا"});
        }

        if(password.length<6){
            return res.status(400).json({error:"كلمة المرور يجب أن تكون 6 أحرف على الأقل"});
        }

        const exists=db.prepare("SELECT id FROM users WHERE username=?").get(username);

        if(exists){
            return res.status(409).json({error:"اسم المستخدم موجود بالفعل"});
        }

        const adminExists=db.prepare("SELECT id FROM users WHERE role='admin'").get();
        const role=username==="adam"&&!adminExists?"admin":"employee";
        const passwordHash=bcrypt.hashSync(password,12);

        const result=db.prepare(`
            INSERT INTO users(name,username,password_hash,role)
            VALUES(?,?,?,?)
        `).run(name,username,passwordHash,role);

        const user=db.prepare(`
            SELECT id,name,username,role,active
            FROM users
            WHERE id=?
        `).get(result.lastInsertRowid);

        return res.status(201).json({user,token:createToken(user)});
    }catch(error){
        if(String(error.message).includes("UNIQUE")){
            return res.status(409).json({error:"اسم المستخدم موجود بالفعل"});
        }
        return res.status(500).json({error:"حدث خطأ أثناء إنشاء الحساب"});
    }
});

app.post("/api/auth/login",(req,res)=>{

    const username=String(req.body.username||"").trim().toLowerCase();
    const password=String(req.body.password||"");

    const user=db.prepare(
        "SELECT * FROM users WHERE username=? AND active=1"
    ).get(username);

    if(
        !user||
        !bcrypt.compareSync(
            password,
            user.password_hash
        )
    ){
        return res.status(401).json({
            error:"اسم المستخدم أو كلمة المرور غير صحيحة"
        });
    }

    const cleanUser={
        id:user.id,
        name:user.name,
        username:user.username,
        role:user.role
    };

    res.json({
        user:cleanUser,
        token:createToken(cleanUser)
    });
});

app.get("/api/products",(req,res)=>{
    res.json(
        db.prepare(
            "SELECT * FROM products ORDER BY id DESC"
        ).all()
    );
});

app.post(
    "/api/products",
    auth,
    adminOnly,
    upload.single("image"),
    (req,res)=>{

        const name=(req.body.name||"").trim();
        const code=(req.body.code||"").trim();
        const buy=Number(req.body.buy_price);
        const sell=Number(req.body.sell_price);
        const quantity=Number(req.body.quantity);
        const category=(req.body.category||"").trim();
        const description=(req.body.description||"").trim();

        if(
            !name||
            !code||
            !category||
            buy<=0||
            sell<=0||
            quantity<0
        ){
            return res.status(400).json({
                error:"بيانات المنتج غير صحيحة"
            });
        }

        try{

            const image=
                req.file
                ?"/uploads/"+req.file.filename
                :null;

            const result=db.prepare(`
                INSERT INTO products
                (
                    name,
                    code,
                    buy_price,
                    sell_price,
                    quantity,
                    category,
                    image,
                    description
                )
                VALUES(?,?,?,?,?,?,?,?)
            `).run(
                name,
                code,
                buy,
                sell,
                quantity,
                category,
                image,
                description
            );

            res.json(
                db.prepare(
                    "SELECT * FROM products WHERE id=?"
                ).get(result.lastInsertRowid)
            );

        }catch{
            res.status(409).json({
                error:"كود المنتج موجود بالفعل"
            });
        }
    }
);

app.put(
    "/api/products/:id",
    auth,
    adminOnly,
    upload.single("image"),
    (req,res)=>{

        const product=db.prepare(
            "SELECT * FROM products WHERE id=?"
        ).get(req.params.id);

        if(!product){
            return res.status(404).json({
                error:"المنتج غير موجود"
            });
        }

        const name=(req.body.name||"").trim();
        const code=(req.body.code||"").trim();
        const buy=Number(req.body.buy_price);
        const sell=Number(req.body.sell_price);
        const quantity=Number(req.body.quantity);
        const category=(req.body.category||"").trim();
        const description=(req.body.description||"").trim();

        if(
            !name||
            !code||
            !category||
            buy<=0||
            sell<=0||
            quantity<0
        ){
            return res.status(400).json({
                error:"بيانات المنتج غير صحيحة"
            });
        }

        const image=
            req.file
            ?"/uploads/"+req.file.filename
            :product.image;

        try{

            db.prepare(`
                UPDATE products
                SET
                    name=?,
                    code=?,
                    buy_price=?,
                    sell_price=?,
                    quantity=?,
                    category=?,
                    image=?,
                    description=?
                WHERE id=?
            `).run(
                name,
                code,
                buy,
                sell,
                quantity,
                category,
                image,
                description,
                product.id
            );

            res.json(
                db.prepare(
                    "SELECT * FROM products WHERE id=?"
                ).get(product.id)
            );

        }catch{
            res.status(409).json({
                error:"كود المنتج موجود بالفعل"
            });
        }
    }
);

app.delete(
    "/api/products/:id",
    auth,
    adminOnly,
    (req,res)=>{

        const product=db.prepare(
            "SELECT id FROM products WHERE id=?"
        ).get(req.params.id);

        if(!product){
            return res.status(404).json({
                error:"المنتج غير موجود"
            });
        }

        db.prepare(
            "DELETE FROM products WHERE id=?"
        ).run(req.params.id);

        res.json({ok:true});
    }
);

app.post("/api/orders",(req,res)=>{

    const customerName=(req.body.customer_name||"").trim();
    const phone=(req.body.phone||"").trim();
    const address=(req.body.address||"").trim();
    const payment=req.body.payment;
    const transactionNumber=
        (req.body.transaction_number||"").trim();

    const items=
        Array.isArray(req.body.items)
        ?req.body.items
        :[];

    if(
        !customerName||
        !phone||
        !address||
        !payment||
        !items.length
    ){
        return res.status(400).json({
            error:"أكمل بيانات الطلب"
        });
    }

    if(
        payment!=="Cash"&&
        !transactionNumber
    ){
        return res.status(400).json({
            error:"رقم العملية مطلوب للدفع الإلكتروني"
        });
    }

    try{

        const transaction=db.transaction(()=>{

            let total=0;
            const rows=[];

            for(const item of items){

                const product=db.prepare(
                    "SELECT * FROM products WHERE id=?"
                ).get(item.product_id);

                const quantity=Number(
                    item.quantity
                );

                if(
                    !product||
                    quantity<1||
                    product.quantity<quantity
                ){
                    throw new Error(
                        "الكمية غير متاحة للمنتج: "+
                        (product?product.name:"")
                    );
                }

                total+=
                    product.sell_price*
                    quantity;

                rows.push({
                    product,
                    quantity
                });
            }

            const order=db.prepare(`
                INSERT INTO orders
                (
                    customer_name,
                    phone,
                    address,
                    payment,
                    transaction_number,
                    status,
                    total
                )
                VALUES(?,?,?,?,?,'new',?)
            `).run(
                customerName,
                phone,
                address,
                payment,
                transactionNumber,
                total
            );

            for(const row of rows){

                db.prepare(`
                    UPDATE products
                    SET quantity=quantity-?
                    WHERE id=?
                `).run(
                    row.quantity,
                    row.product.id
                );

                db.prepare(`
                    INSERT INTO order_items
                    (
                        order_id,
                        product_id,
                        product_name,
                        price,
                        quantity,
                        buy_price
                    )
                    VALUES(?,?,?,?,?,?)
                `).run(
                    order.lastInsertRowid,
                    row.product.id,
                    row.product.name,
                    row.product.sell_price,
                    row.quantity,
                    row.product.buy_price
                );
            }

            return order.lastInsertRowid;
        });

        const orderId=transaction();

        res.json({
            id:orderId,
            message:"تم تسجيل الطلب بنجاح"
        });

    }catch(error){

        res.status(400).json({
            error:error.message
        });

    }
});

app.get(
    "/api/orders",
    auth,
    employeeOrAdmin,
    (req,res)=>{

        const orders=db.prepare(
            "SELECT * FROM orders ORDER BY id DESC"
        ).all();

        for(const order of orders){

            order.items=db.prepare(`
                SELECT *
                FROM order_items
                WHERE order_id=?
            `).all(order.id);

        }

        res.json(orders);
    }
);

app.patch(
    "/api/orders/:id/status",
    auth,
    employeeOrAdmin,
    (req,res)=>{

        const allowed=[
            "new",
            "processing",
            "shipped",
            "delivered",
            "cancelled"
        ];

        const status=req.body.status;

        if(!allowed.includes(status)){
            return res.status(400).json({
                error:"حالة غير صحيحة"
            });
        }

        const transaction=db.transaction(()=>{

            const order=db.prepare(
                "SELECT * FROM orders WHERE id=?"
            ).get(req.params.id);

            if(!order){
                throw new Error(
                    "الطلب غير موجود"
                );
            }

            if(
                order.status!=="cancelled"&&
                status==="cancelled"
            ){

                const items=db.prepare(`
                    SELECT *
                    FROM order_items
                    WHERE order_id=?
                `).all(order.id);

                for(const item of items){

                    db.prepare(`
                        UPDATE products
                        SET quantity=quantity+?
                        WHERE id=?
                    `).run(
                        item.quantity,
                        item.product_id
                    );
                }
            }

            if(
                order.status==="cancelled"&&
                status!=="cancelled"
            ){

                const items=db.prepare(`
                    SELECT *
                    FROM order_items
                    WHERE order_id=?
                `).all(order.id);

                for(const item of items){

                    const product=db.prepare(
                        "SELECT quantity FROM products WHERE id=?"
                    ).get(item.product_id);

                    if(
                        !product||
                        product.quantity<item.quantity
                    ){
                        throw new Error(
                            "المخزون غير كاف لإعادة الطلب"
                        );
                    }

                    db.prepare(`
                        UPDATE products
                        SET quantity=quantity-?
                        WHERE id=?
                    `).run(
                        item.quantity,
                        item.product_id
                    );
                }
            }

            db.prepare(`
                UPDATE orders
                SET status=?
                WHERE id=?
            `).run(
                status,
                order.id
            );

            return order.id;
        });

        try{

            const id=transaction();

            res.json(
                db.prepare(
                    "SELECT * FROM orders WHERE id=?"
                ).get(id)
            );

        }catch(error){

            res.status(400).json({
                error:error.message
            });

        }
    }
);

app.post(
    "/api/purchases",
    auth,
    adminOnly,
    (req,res)=>{

        const productId=Number(
            req.body.product_id
        );

        const quantity=Number(
            req.body.quantity
        );

        const product=db.prepare(
            "SELECT * FROM products WHERE id=?"
        ).get(productId);

        if(
            !product||
            quantity<1
        ){
            return res.status(400).json({
                error:"بيانات الشراء غير صحيحة"
            });
        }

        const transaction=db.transaction(()=>{

            db.prepare(`
                UPDATE products
                SET quantity=quantity+?
                WHERE id=?
            `).run(
                quantity,
                product.id
            );

            db.prepare(`
                INSERT INTO purchases
                (
                    product_id,
                    quantity,
                    total
                )
                VALUES(?,?,?)
            `).run(
                product.id,
                quantity,
                product.buy_price*quantity
            );

        });

        transaction();

        res.json({
            ok:true
        });
    }
);

app.get(
    "/api/dashboard",
    auth,
    adminOnly,
    (req,res)=>{

        const products=db.prepare(`
            SELECT COUNT(*) AS value
            FROM products
        `).get().value;

        const sales=db.prepare(`
            SELECT COALESCE(SUM(total),0) AS value
            FROM orders
            WHERE status!='cancelled'
        `).get().value;

        const purchases=db.prepare(`
            SELECT COALESCE(SUM(total),0) AS value
            FROM purchases
        `).get().value;

        const profit=db.prepare(`
            SELECT COALESCE(
                SUM(
                    (oi.price-oi.buy_price)*
                    oi.quantity
                ),
                0
            ) AS value
            FROM order_items oi
            JOIN orders o
            ON o.id=oi.order_id
            WHERE o.status!='cancelled'
        `).get().value;

        const orders=db.prepare(`
            SELECT COUNT(*) AS value
            FROM orders
            WHERE status='new'
        `).get().value;

        res.json({
            products,
            sales,
            purchases,
            profit,
            orders
        });
    }
);

app.get(
    "/api/users",
    auth,
    adminOnly,
    (req,res)=>{

        res.json(
            db.prepare(`
                SELECT
                    id,
                    name,
                    username,
                    role,
                    active,
                    created_at
                FROM users
                ORDER BY id DESC
            `).all()
        );

    }
);

app.patch(
    "/api/users/:id",
    auth,
    adminOnly,
    (req,res)=>{

        const user=db.prepare(
            "SELECT * FROM users WHERE id=?"
        ).get(req.params.id);

        if(!user){
            return res.status(404).json({
                error:"المستخدم غير موجود"
            });
        }

        if(user.id===req.user.id){
            return res.status(400).json({
                error:"لا يمكنك إيقاف حسابك"
            });
        }

        db.prepare(`
            UPDATE users
            SET active=?
            WHERE id=?
        `).run(
            req.body.active?1:0,
            user.id
        );

        res.json({
            ok:true
        });
    }
);

app.get("*",(req,res)=>{
    res.sendFile(
        path.join(
            __dirname,
            "public",
            "index.html"
        )
    );
});

app.listen(
    PORT,
    ()=>{
        console.log(
            "HAMMER running on port "+PORT
        );
    }
);
