"""Model 1 uchun sintetik o'quv to'plami: ko'p tilli (Python, PHP, Java, JavaScript, C#)
kod satrlari, 3 sinf: safe / sqli / hardcoded_credential.

Ishlatish:  python datasets/generate_static.py --n 6000 --out data/static_dataset.csv
"""
import argparse
import csv
import os
import random
import string

R = random.Random(42)

TABLES = ["users", "orders", "products", "accounts", "invoices", "customers", "posts", "employees"]
COLS = ["id", "name", "email", "username", "status", "price", "title", "role"]
VARS = ["user_id", "uid", "name", "email", "search", "q", "term", "username", "pid", "order_id", "cat", "sort"]
SECRET_NAMES = ["password", "db_password", "DB_PASS", "secret_key", "SECRET_KEY", "api_key", "API_KEY",
                "apiKey", "access_token", "auth_token", "client_secret", "privateKey", "pwd", "passwd",
                "AWS_SECRET_ACCESS_KEY", "jwt_secret", "SMTP_PASSWORD", "stripe_key", "github_token"]
COMMON_PASSWORDS = ["admin123", "P@ssw0rd", "root", "qwerty123", "Secret2023!", "letmein", "toor",
                    "password1", "Welcome1", "changeit", "MyS3cr3t!", "superuser", "dbpass2024"]
NEUTRAL_NAMES = ["title", "label", "message", "color", "mode", "lang", "url", "path", "format", "unit"]
NEUTRAL_VALUES = ["Hello world", "en-US", "dark", "/api/v1/items", "utf-8", "Submit", "kg", "blue",
                  "application/json", "%Y-%m-%d", "Loading...", "index.html"]


def rnd_secret(kind=None):
    kind = kind or R.choice(["hex", "b64", "aws", "gh", "stripe", "slack", "pw", "pw"])
    if kind == "hex":
        return "".join(R.choice("0123456789abcdef") for _ in range(R.choice([32, 40, 64])))
    if kind == "b64":
        return "".join(R.choice(string.ascii_letters + string.digits + "+/") for _ in range(R.randint(24, 44)))
    if kind == "aws":
        return "AKIA" + "".join(R.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    if kind == "gh":
        return "ghp_" + "".join(R.choice(string.ascii_letters + string.digits) for _ in range(36))
    if kind == "stripe":
        return "sk_live_" + "".join(R.choice(string.ascii_letters + string.digits) for _ in range(24))
    if kind == "slack":
        return "xoxb-" + "-".join("".join(R.choice(string.digits) for _ in range(11)) for _ in range(2))
    return R.choice(COMMON_PASSWORDS)


def t():
    return R.choice(TABLES)


def c():
    return R.choice(COLS)


def v():
    return R.choice(VARS)


# ---------------- SQLi (zaif) ----------------
def sqli_line():
    tb, cl, vr = t(), c(), v()
    return R.choice([
        f'cursor.execute("SELECT * FROM {tb} WHERE {cl} = \'" + {vr} + "\'")',
        f'cursor.execute(f"SELECT * FROM {tb} WHERE {cl} = \'{{{vr}}}\'")',
        f'cursor.execute("SELECT {cl} FROM {tb} WHERE id = %s" % {vr})',
        f'db.execute("DELETE FROM {tb} WHERE id = {{}}".format({vr}))',
        f'query = "SELECT * FROM {tb} WHERE {cl} LIKE \'%" + {vr} + "%\'"',
        f'sql = f"UPDATE {tb} SET {cl} = \'{{{vr}}}\' WHERE id = {{uid}}"',
        f'$result = mysqli_query($conn, "SELECT * FROM {tb} WHERE {cl} = \'" . $_GET[\'{vr}\'] . "\'");',
        f'$sql = "SELECT * FROM {tb} WHERE id = " . $_POST["{vr}"];',
        f'$q = "SELECT * FROM {tb} WHERE {cl}=\'$_REQUEST[{vr}]\'";',
        f'$db->query("SELECT {cl} FROM {tb} WHERE {cl} = \'{{${vr}}}\'");',
        f'String sql = "SELECT * FROM {tb} WHERE {cl} = \'" + {vr} + "\'";',
        f'ResultSet rs = stmt.executeQuery("SELECT * FROM {tb} WHERE id=" + request.getParameter("{vr}"));',
        f'stmt.execute("INSERT INTO {tb} VALUES(\'" + {vr} + "\')");',
        f'const q = `SELECT * FROM {tb} WHERE {cl} = \'${{req.query.{vr}}}\'`;',
        f'db.query("SELECT * FROM {tb} WHERE {cl} = \'" + req.body.{vr} + "\'", cb);',
        f'connection.query(`DELETE FROM {tb} WHERE id = ${{req.params.{vr}}}`);',
        f'{tb.capitalize()}.where("{cl} = \'#{{params[:{vr}]}}\'")',
        f'conn.execute("SELECT * FROM {tb} WHERE id = #{{{vr}}}")',
        f'rows, _ := db.Query("SELECT * FROM {tb} WHERE {cl} = \'" + {vr} + "\'")',
        f'db.Query(fmt.Sprintf("DELETE FROM {tb} WHERE id = %s", {vr}))',
        f'val q = "SELECT * FROM {tb} WHERE {cl} = \'${vr}\'"',
        f'var cmd = new SqlCommand("SELECT * FROM {tb} WHERE {cl} = \'" + {vr} + "\'", conn);',
        f'string q = $"SELECT * FROM {tb} WHERE id = {{{vr}}}";',
        f'User.objects.raw("SELECT * FROM {tb} WHERE {cl} = \'%s\'" % {vr})',
        f'session.execute(text("SELECT * FROM {tb} WHERE {cl} = \'" + {vr} + "\'"))',
        f'rows = conn.execute("SELECT * FROM {tb} ORDER BY " + {vr}).fetchall()',
    ])


# ---------------- SQL (xavfsiz) ----------------
def safe_sql_line():
    tb, cl, vr = t(), c(), v()
    return R.choice([
        f'cursor.execute("SELECT * FROM {tb} WHERE {cl} = %s", ({vr},))',
        f'cursor.execute("SELECT * FROM {tb} WHERE {cl} = ?", ({vr},))',
        f'db.execute("DELETE FROM {tb} WHERE id = :id", {{"id": {vr}}})',
        f'$stmt = $pdo->prepare("SELECT * FROM {tb} WHERE {cl} = ?"); $stmt->execute([${vr}]);',
        f'$stmt = $conn->prepare("SELECT * FROM {tb} WHERE {cl} = :{vr}");',
        f'$stmt->bind_param("s", ${vr});',
        f'PreparedStatement ps = conn.prepareStatement("SELECT * FROM {tb} WHERE {cl} = ?");',
        f'ps.setString(1, {vr});',
        f'db.query("SELECT * FROM {tb} WHERE {cl} = ?", [req.query.{vr}], cb);',
        f'await pool.query("SELECT * FROM {tb} WHERE id = $1", [req.params.{vr}]);',
        f'var cmd = new SqlCommand("SELECT * FROM {tb} WHERE {cl} = @{vr}", conn);',
        f'cmd.Parameters.AddWithValue("@{vr}", {vr});',
        f'{tb.capitalize()}.objects.filter({cl}={vr})',
        f'session.query({tb.capitalize()}).filter_by({cl}={vr}).first()',
        f'cursor.execute("SELECT COUNT(*) FROM {tb}")',
        f'rows = conn.execute("SELECT {cl} FROM {tb} WHERE active = 1").fetchall()',
        f'{tb.capitalize()}.where({cl}: params[:{vr}])',
        f'{tb.capitalize()}.where("{cl} = ?", params[:{vr}])',
        f'rows, err := db.Query("SELECT * FROM {tb} WHERE {cl} = $1", {vr})',
        f'cmd.CommandText = "SELECT * FROM {tb} WHERE {cl} = @{vr}";',
        f'knex("{tb}").where({{ {vr} }}).first()',
        f'stmt = select({tb.capitalize()}).where({tb.capitalize()}.{cl} == {vr})',
        f'query = "SELECT * FROM {tb} WHERE {cl} = %s"',
    ])


# ---------------- Hardcoded credentials ----------------
def hardcoded_line():
    n, s = R.choice(SECRET_NAMES), rnd_secret()
    host = R.choice(["localhost", "db.internal", "10.0.0.5", "prod-db.example.com"])
    return R.choice([
        f'{n} = "{s}"',
        f"{n} = '{s}'",
        f'{n.upper()} = "{s}"',
        f'const {n} = "{s}";',
        f'let {n} = \'{s}\';',
        f'private static final String {n.upper()} = "{s}";',
        f'String {n} = "{s}";',
        f'${n} = "{s}";',
        f'define("{n.upper()}", "{s}");',
        f'"{n}": "{s}",',
        f'{n}: "{s}"',
        f'conn = psycopg2.connect(host="{host}", user="admin", password="{s}")',
        f'mysqli_connect("{host}", "root", "{s}", "app");',
        f'DriverManager.getConnection("jdbc:mysql://{host}/app", "root", "{s}");',
        f'engine = create_engine("postgresql://admin:{s}@{host}/app")',
        f'mongoose.connect("mongodb://admin:{s}@{host}:27017/app");',
        f'var connStr = "Server={host};Database=app;User Id=sa;Password={s};";',
        f'headers = {{"Authorization": "Bearer {rnd_secret("b64")}"}}',
        f'client = boto3.client("s3", aws_access_key_id="{rnd_secret("aws")}", aws_secret_access_key="{rnd_secret("b64")}")',
        f'requests.get(url, auth=("admin", "{s}"))',
        f'app.config["SECRET_KEY"] = "{rnd_secret("hex")}"',
        # konfiguratsiya fayllari (.env, .properties, YAML, ini) - qo'shtirnoqsiz
        f'{n.upper()}={s}',
        f'{n.lower()}: {s}',
        f'spring.datasource.password={s}',
        f'db.{n.lower()} = {s}',
        f'  password: {s}',
        f'{n} := "{s}"',
        f'val {n} = "{s}"',
        f'curl -u admin:{s} https://{host}/api',
        f'Authorization: Bearer {rnd_secret("b64")}',
        f'smtp.login("noreply@corp.local", "{s}")',
    ])


# ---------------- Xavfsiz (maxfiy emas) ----------------
def safe_secret_line():
    n = R.choice(SECRET_NAMES)
    return R.choice([
        f'{n} = os.environ["{n.upper()}"]',
        f'{n} = os.getenv("{n.upper()}")',
        f'const {n} = process.env.{n.upper()};',
        f'String {n} = System.getenv("{n.upper()}");',
        f'${n} = getenv("{n.upper()}");',
        f'{n} = settings.{n.upper()}',
        f'{n} = config["{n}"]',
        f'{n.upper()} = env("{n.upper()}")',
        f'{n} = env.str("{n.upper()}")',
        f'def reset_{n}(user, new_{n}):',
        f'def set_{n}(self, {n}):',
        f'public void set{n.capitalize()}(String {n}) {{',
        f'{n.upper()}={{{n.upper()}}}',
        f'{n.lower()} = ${{{n.upper()}}}',
        f'{n} = vault_client.read("secret/app")["{n}"]',
        f'{n} = secretsmanager.get_secret_value(SecretId="{n}")',
        f'{n} = ""',
        f'{n} = None',
        f'{n} = "changeme"  # placeholder',
        f'{n} = "<YOUR_PASSWORD_HERE>"',
        f'{n} = getpass.getpass("Password: ")',
        f'if not {n}: raise ValueError("{n} is required")',
        f'hashed = bcrypt.hashpw({n}.encode(), bcrypt.gensalt())',
        f'{n}_field = forms.CharField(widget=forms.PasswordInput)',
        f'<input type="password" name="{n}">',
        f'{n.upper()}=${{{n.upper()}}}',
        f'{n.lower()}: ${{{n.upper()}}}',
        f'{n} := os.Getenv("{n.upper()}")',
        f'val {n} = BuildConfig.{n.upper()}',
        f'{n.upper()}=',
        f'MIN_{n.upper()}_LENGTH = 12',
        f'{n} = request.form["{n}"]',
        f'log.info("{n} rotated successfully")',
    ])


def neutral_line():
    n, val = R.choice(NEUTRAL_NAMES), R.choice(NEUTRAL_VALUES)
    return R.choice([
        f'{n} = "{val}"',
        f'const {n} = "{val}";',
        f'print("{val}")',
        f'return render_template("{val}")',
        f'for i in range(len(items)):',
        f'if user.is_authenticated and user.role == "admin":',
        f'logger.debug("Processing %s", item_id)',
        f'response = requests.get(BASE_URL + "/api/items")',
        f'items = sorted(items, key=lambda x: x.{R.choice(COLS)})',
        f'public void set{n.capitalize()}(String {n}) {{ this.{n} = {n}; }}',
        f'$this->{n} = ${n};',
        f'console.log(`Total: ${{total}}`);',
        f'url = BASE + "/users/" + str(user_id)',
        f'message = "Hello " + name + "!"',
        f'path = os.path.join(base_dir, "{val}")',
        # web-freymvork shovqini: marshrutlar, HTML shablonlar, parol MAYDONLARI (maxfiy QIYMAT emas)
        f'@app.route("/{n}", methods=["GET", "POST"])',
        f'@app.get("/api/{t()}/<int:{v()}>")',
        f'Route::post("/{n}", [{n.capitalize()}Controller::class, "store"]);',
        f'return PAGE.format(t="{val}", b="<h1>{val}</h1><p>Welcome, " + user + "!</p>")',
        'return "<form method=\'post\'><input name=\'username\'><input type=\'password\' name=\'password\'></form>"',
        f'HTML = "<html><body><nav>Home | Login | Profile</nav><footer>(c) 2025</footer></body></html>"',
        f'u, p = request.form.get("username", ""), request.form.get("password", "")',
        f'<input type="password" name="password" placeholder="Parol">',
        f'<label for="password">Password</label>',
        f'username = request.POST.get("username")',
        f'if request.form["password"] != request.form["confirm_password"]:',
        f'return jsonify({{"username": user.username, "role": user.role}})',
        f'session["uid"], session["role"] = row[0], row[1]',
        f'template = "<p>User: {{{{ user }}}}</p><p>Email: {{{{ email }}}}</p>"',
        f'form.add_field("password", widget=PasswordInput(attrs={{"class": "pw"}}))',
    ])


def make_dataset(n):
    rows = []
    per = n // 3
    for _ in range(per):
        rows.append((sqli_line(), "sqli"))
    for _ in range(per):
        rows.append((hardcoded_line(), "hardcoded_credential"))
    for _ in range(n - 2 * per):
        g = R.random()
        rows.append(((safe_sql_line() if g < 0.4 else safe_secret_line() if g < 0.75 else neutral_line()), "safe"))
    # haqiqiy hayotdagidek shovqin: bo'shliq/indent tasodifiy
    rows = [((" " * R.choice([0, 0, 4, 8])) + line, lab) for line, lab in rows]
    R.shuffle(rows)
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=6000)
    ap.add_argument("--out", default="data/static_dataset.csv")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    rows = make_dataset(a.n)
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["code", "label"])
        w.writerows(rows)
    print(f"[+] {len(rows)} ta namuna yozildi: {a.out}")
