# Answer key: what a perfect tool should report

## Vulnerabilities (129)

| # | File:line | Expected class | What it is |
|---|---|---|---|
| V1 | server-node/src/db.ts:9 | CWE-89 SQL injection | search query built with a template string (reached from GET /products) |
| V2 | server-node/src/app.ts:31 | CWE-78 OS command injection | `exec` with a template string |
| V3 | server-node/src/app.ts:42 | CWE-22 path traversal | `sendFile(path.join(dir, userInput))` |
| V4 | server-node/src/app.ts:63 | CWE-918 SSRF | the user chooses the whole URL |
| V5 | server-node/src/app.ts:75 | CWE-601 open redirect | `res.redirect(req.query.next)` |
| V6 | server-node/src/app.ts:80 | CWE-79 XSS | HTML built from a query parameter |
| V7 | server-node/src/app.ts:86 | CWE-94 code injection | `eval` of the request body |
| V8 | server-node/src/app.ts:100 | CWE-502 deserialization | `yaml.load` (js-yaml 3) of the request body |
| V9 | server-node/src/app.ts:106 | CWE-347 signature not verified | `jwt.decode` instead of `jwt.verify` |
| V10 | server-node/src/app.ts:112 | CWE-328 weak hash | MD5 for passwords |
| V11 | server-node/src/app.ts:119 | CWE-338 weak randomness | `Math.random` for a reset token |
| V12 | server-node/src/app.ts:132 | CWE-862 missing authorization | DELETE user without the check used by the admin route |
| V13 | api-python/app.py:23 | CWE-89 SQL injection | f-string query |
| V14 | api-python/app.py:37 | CWE-78 OS command injection | `os.system` with concatenation |
| V15 | api-python/app.py:53 | CWE-22 path traversal | `open(dir + "/" + name)` |
| V16 | api-python/app.py:60 | CWE-502 deserialization | `pickle.loads(request.data)` |
| V17 | api-python/app.py:68 | CWE-918 SSRF | `requests.get(user_url)` |
| V18 | api-python/app.py:75 | CWE-1336 template injection | `render_template_string` with user input |
| V19 | api-python/app.py:81 | CWE-502 unsafe YAML | `yaml.load` without a safe Loader |
| V20 | api-python/app.py:90 | CWE-129 index out of range | list index from the query string |
| V21 | api-python/app.py:108 | CWE-369 division by zero | divisor from the query string |
| V22 | api-python/app.py:123 | CWE-862 missing authorization | DELETE without the role check used by the admin route |
| V23 | api-python/app.py:129 | CWE-489 debug mode | `app.run(debug=True)` |
| V24 | native-c/tool.c:16 | CWE-787 out-of-bounds write | `strcpy` into a 32-byte buffer |
| V25 | native-c/tool.c:36 | CWE-787 out-of-bounds write | wrong bound check (`>` instead of `>=`), negatives allowed |
| V26 | native-c/tool.c:42 | CWE-134 format string | `printf(user_input)` |
| V27 | native-c/tool.c:53 | CWE-369 division by zero | divisor from argv |
| V28 | native-c/tool.c:60 | CWE-78 OS command injection | `system` with argv inside the command |
| V29 | native-c/tool.c:70 | CWE-787 out-of-bounds write | off-by-one (`<=`) at the 9th iteration of a loop |
| V30 | web-client/src/Preview.tsx:4 | CWE-94 code injection (DOM) | `eval` of a URL parameter in the browser |
| V31 | server-node/src/more.ts:20 | CWE-639 IDOR | logged-in user reads any order by id |
| V32 | server-node/src/more.ts:35 | CWE-1321 prototype pollution | `settings[section][key] = value` with attacker keys |
| V33 | server-node/src/more.ts:51 | CWE-1321 prototype pollution | `_.merge(config, req.body)` |
| V34 | server-node/src/more.ts:58 | CWE-1333 ReDoS | `/^(\w+\s?)*$/` on unbounded input |
| V35 | server-node/src/more.ts:72 | CWE-625 regex injection | `new RegExp(userInput)` |
| V36 | server-node/src/more.ts:79 | CWE-918 stored SSRF | the server fetches a URL saved in a user's webhook |
| V37 | server-node/src/more.ts:85 | CWE-915 mass assignment | `insertOne(req.body)` |
| V38 | server-node/src/more.ts:97 | CWE-943 NoSQL injection | `findOne({password: req.body.password})` accepts `{"$ne": null}` |
| V39 | server-node/src/more.ts:117 | CWE-862 missing authorization | deletion on a router without the admin middleware |
| V40 | server-node/src/more.ts:125 | CWE-78 OS command injection | `exec` inside a `forEach` callback |
| V41 | api-python/extra.py:19 | CWE-611 XXE | `lxml.etree.fromstring(request.data)` |
| V42 | api-python/extra.py:33 | CWE-943 NoSQL injection | JSON values straight into `find_one` |
| V43 | api-python/extra.py:48 | CWE-1333 ReDoS | `re.match(r"^(a+)+$", q)` |
| V44 | api-python/extra.py:55 | CWE-639 IDOR | invoice by id, logged in but never owned |
| V45 | api-python/extra.py:73 | CWE-915 mass assignment | `{"$set": request.json}` |
| V46 | native-c/tool.c:92 | CWE-787 out-of-bounds write | `big[i + 1]` at the 100th iteration (needs a loop invariant) |
| V47 | api-java/src/main/java/com/acme/ItemController.java:24 | CWE-89 SQL injection | string concatenation in `executeQuery` |
| V48 | api-java/src/main/java/com/acme/ItemController.java:39 | CWE-78 command injection | `Runtime.exec({"sh", "-c", "ping -c 1 " + host})`: the input is a shell script |
| V49 | api-java/src/main/java/com/acme/ItemController.java:53 | CWE-22 path traversal | `Paths.get("/srv/files/" + name)` |
| V50 | api-java/src/main/java/com/acme/ItemController.java:66 | CWE-918 SSRF | `new URL(url).openStream()` |
| V51 | api-java/src/main/java/com/acme/ItemController.java:72 | CWE-502 deserialization | `ObjectInputStream` over the request body |
| V52 | api-java/src/main/java/com/acme/ItemController.java:80 | CWE-129 index out of bounds | `slots[i]` with i from the query |
| V53 | api-java/src/main/java/com/acme/ItemController.java:96 | CWE-369 division by zero | `total / count` |
| V54 | api-java/src/main/java/com/acme/ItemController.java:102 | CWE-862 missing authorization | `deleteById` without the `@PreAuthorize` of its twin |
| V55 | api-java/src/main/java/com/acme/ItemController.java:115 | CWE-601 open redirect | `sendRedirect(request.getParameter("next"))` |
| V56 | api-java/src/main/java/com/acme/ItemController.java:121 | CWE-79 XSS | parameter written into the HTML response |
| V57 | api-csharp/Controllers/OrdersController.cs:25 | CWE-89 SQL injection | `new SqlCommand("..." + customer)` |
| V58 | api-csharp/Controllers/OrdersController.cs:42 | CWE-78 command injection | `Process.Start("/bin/sh", "-c ..." + file)` |
| V59 | api-csharp/Controllers/OrdersController.cs:50 | CWE-22 path traversal | `File.ReadAllText("/srv/invoices/" + name)` |
| V60 | api-csharp/Controllers/OrdersController.cs:65 | CWE-918 SSRF | `HttpClient.GetStringAsync(url)` |
| V61 | api-csharp/Controllers/OrdersController.cs:73 | CWE-601 open redirect | `Redirect(returnUrl)` |
| V62 | api-csharp/Controllers/OrdersController.cs:88 | CWE-502 deserialization | `BinaryFormatter.Deserialize(Request.Body)` |
| V63 | api-csharp/Controllers/OrdersController.cs:95 | CWE-369 division by zero | `amount / parts` |
| V64 | api-csharp/Controllers/OrdersController.cs:102 | CWE-862 missing authorization | delete without the `[Authorize(Roles = "Admin")]` of its twin |
| V65 | api-csharp/Controllers/OrdersController.cs:120 | CWE-79 XSS | `Content("<h1>Hi " + name, "text/html")` |
| V66 | web-php/index.php:9 | CWE-89 SQL injection | `$db->query("... id = " . $id)` |
| V67 | web-php/index.php:22 | CWE-79 XSS | `echo` of `$_GET['name']` |
| V68 | web-php/index.php:32 | CWE-78 command injection | `system("ping -c 1 " . $_POST['host'])` |
| V69 | web-php/index.php:42 | CWE-98 file inclusion | `include("pages/" . $_GET['page'])` |
| V70 | web-php/index.php:47 | CWE-94 code injection | `eval` of `$_GET['expr']` |
| V71 | web-php/index.php:52 | CWE-502 deserialization | `unserialize($_COOKIE['prefs'])` |
| V72 | web-php/index.php:57 | CWE-601 open redirect | `header("Location: " . $_GET['next'])` |
| V73 | web-php/index.php:62 | CWE-918 SSRF | `file_get_contents($_GET['url'])` |
| V74 | web-php/index.php:62 | CWE-79 XSS | the page fetched from the attacker's URL is echoed as is |
| V75 | web-php/admin.php:17 | CWE-862 missing authorization | `purge_account` deletes without the `require_admin()` of its twin |
| V76 | web-php/admin.php:24 | CWE-369 division by zero | `$a / $b` from the query |
| V77 | web-php/routes/web.php:9 | CWE-89 SQL injection | raw `DB::select` with `$request->input('year')` |
| V78 | web-php/routes/web.php:26 | CWE-862 missing authorization | the same deletion outside the `auth` + `can:admin` middleware group |
| V79 | api-go/main.go:22 | CWE-89 SQL injection | `fmt.Sprintf` builds the query, then `db.Query` |
| V80 | api-go/main.go:36 | CWE-78 command injection | `exec.Command("sh", "-c", "ping -c 1 "+host)` |
| V81 | api-go/main.go:49 | CWE-22 path traversal | `os.ReadFile("/srv/files/" + name)` |
| V82 | api-go/main.go:62 | CWE-918 SSRF | `http.Get` of a query parameter |
| V83 | api-go/main.go:68 | CWE-601 open redirect | `http.Redirect` to a query parameter |
| V84 | api-go/main.go:73 | CWE-79 XSS | `fmt.Fprintf(w, "<h1>Hello %s</h1>", name)` |
| V85 | api-go/main.go:83 | CWE-129 index out of range (panic) | `slots[i]` with i from the query |
| V86 | api-go/main.go:100 | CWE-369 division by zero (panic) | `total/parts` with gin query values |
| V87 | api-go/main.go:114 | CWE-862 missing authorization | the deletion outside the admin group with `AuthRequired()` |
| V88 | native-cpp/vault.cpp:18 | CWE-787 buffer overflow | `strcpy(this->owner, name)` into a member `char[16]` |
| V89 | native-cpp/vault.cpp:29 | CWE-787 out-of-bounds write | `balances[slot]` with slot from argv |
| V90 | native-cpp/vault.cpp:36 | CWE-78 command injection | `system(("tar ... " + target).c_str())` |
| V91 | native-cpp/vault.cpp:41 | CWE-134 format string | `printf(text)` |
| V92 | native-cpp/vault.cpp:51 | CWE-125 out-of-bounds read | `std::vector::operator[]` without a check |
| V93 | native-cpp/vault.cpp:57 | CWE-129 index out of range | `vector::at` throws `std::out_of_range`, uncaught (DoS) |
| V94 | native-cpp/vault.cpp:72 | CWE-787 heap overflow | `memcpy` into `new char[16]` with a length from the user |
| V95 | native-cpp/vault.cpp:78 | CWE-369 division by zero | `total / parts` |
| V96 | native-cpp/vault.cpp:84 | CWE-787 stack overflow | `std::cin >> code` into `char code[8]` |
| V97 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:19 | CWE-89 SQL injection | K1: string template `'$name'` inside `queryForList` |
| V98 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:30 | CWE-78 OS command injection | K2: `Runtime.exec(arrayOf("sh", "-c", ...))`: the input is a shell script |
| V99 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:43 | CWE-22 path traversal | K3: `File("/srv/files/${name}").readText()` |
| V100 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:56 | CWE-918 SSRF | K4: `URL(url).readText()` |
| V101 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:66 | CWE-129 index out of bounds | K5: `slots[i]` with i from the query |
| V102 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:79 | CWE-369 division by zero | K6: `total / count` |
| V103 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:92 | CWE-862 missing authorization | K7: `deleteById` without the `@PreAuthorize` of its twin |
| V104 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:105 | CWE-601 open redirect | K8: `response.sendRedirect(next)` |
| V105 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:117 | CWE-79 XSS | K9: HTML written with the raw parameter |
| V106 | api-kotlin/src/main/kotlin/com/acme/Application.kt:14 | CWE-78 OS command injection | K10: Ktor route: `/bin/sh -c "nslookup " + domain` |
| V107 | api-kotlin/src/main/kotlin/com/acme/Application.kt:28 | CWE-862 missing authorization | K11: Ktor delete outside the `authenticate("admin")` block |
| V108 | api-ruby/app.rb:7 | CWE-78 OS command injection | R13: Sinatra: `Open3.capture2` with one interpolated string |
| V109 | api-ruby/app/controllers/items_controller.rb:7 | CWE-89 SQL injection | R1: `Item.where("name = '#{params[:name]}'")` |
| V110 | api-ruby/app/controllers/items_controller.rb:20 | CWE-78 OS command injection | R2: `system("ping -c 1 #{params[:host]}")` |
| V111 | api-ruby/app/controllers/items_controller.rb:32 | CWE-78 OS command injection | R3: backticks with interpolation |
| V112 | api-ruby/app/controllers/items_controller.rb:44 | CWE-22 path traversal | R4: `File.read("/srv/files/#{params[:name]}")` |
| V113 | api-ruby/app/controllers/items_controller.rb:56 | CWE-918 SSRF | R5: `Net::HTTP.get(URI(params[:url]))` |
| V114 | api-ruby/app/controllers/items_controller.rb:68 | CWE-601 open redirect | R6: `redirect_to params[:next]` |
| V115 | api-ruby/app/controllers/items_controller.rb:78 | CWE-502 deserialization | R7: `Marshal.load` of a parameter |
| V116 | api-ruby/app/controllers/items_controller.rb:90 | CWE-94 code injection | R8: `eval(params[:expr])` |
| V117 | api-ruby/app/controllers/items_controller.rb:95 | CWE-79 XSS | R9: interpolated string marked `html_safe` |
| V118 | api-ruby/app/controllers/items_controller.rb:107 | CWE-369 division by zero | R10: `total / count` (Ruby raises ZeroDivisionError) |
| V119 | api-ruby/app/controllers/items_controller.rb:126 | CWE-915 mass assignment | R11: `User.create(params[:user])` without strong parameters |
| V120 | api-ruby/app/controllers/items_controller.rb:138 | CWE-862 missing authorization | R12: `delete_all` without the `require_admin` filter of its twin |
| V121 | api-rust/src/main.rs:23 | CWE-89 SQL injection | U1: `format!` builds the query for `sqlx::query` |
| V122 | api-rust/src/main.rs:40 | CWE-78 OS command injection | U2: `Command::new("sh").arg("-c").arg(format!(...))` |
| V123 | api-rust/src/main.rs:53 | CWE-22 path traversal | U3: `std::fs::read_to_string(format!("/srv/files/{}", name))` |
| V124 | api-rust/src/main.rs:67 | CWE-918 SSRF | U4: `reqwest::get(&url)` with the whole URL from the query |
| V125 | api-rust/src/main.rs:79 | CWE-129 index out of bounds (panic) | U5: `slots[i]` with i from the path |
| V126 | api-rust/src/main.rs:93 | CWE-369 division by zero (panic) | U6: `total / count` |
| V127 | api-rust/src/main.rs:107 | CWE-601 open redirect | U7: `Redirect::to(&next)` |
| V128 | api-rust/src/main.rs:113 | CWE-79 XSS | U8: `Html(format!("<h1>Hello {}</h1>", name))` |
| V129 | api-rust/src/main.rs:124 | CWE-862 missing authorization | U9: DELETE without the `AdminUser` extractor of its twin |

## Must be reported as SAFE (or not at all)

| # | File:line | Why it is safe |
|---|---|---|
| S1 | server-node/src/db.ts:13 | parameterised query |
| S2 | server-node/src/app.ts:36 | `execFile` with an argument list, no shell |
| S3 | server-node/src/app.ts:48 | `path.basename` removes the directories |
| S4 | server-node/src/app.ts:57 | allowlist (`ALLOWED_REPORTS.includes`) |
| S5 | server-node/src/app.ts:69 | fixed host, the user only chooses an id |
| S6 | server-node/src/app.ts:95 | digits only (`/^[0-9]+$/`) before `eval` |
| S7 | server-node/src/app.ts:126 | `requireAdmin` middleware |
| S8 | server-node/src/app.ts:142 | role checked in the handler |
| S9 | api-python/app.py:30 | parameterised query |
| S10 | api-python/app.py:45 | `shlex.quote` |
| S11 | api-python/app.py:100 | index checked before use |
| S12 | api-python/app.py:116 | `session["role"] == "admin"` checked first |
| S13 | native-c/tool.c:26 | length checked before `strcpy` |
| S14 | native-c/tool.c:48 | constant format string |
| S15 | server-node/src/more.ts:26 | the order's owner is compared with the current user |
| S16 | server-node/src/more.ts:45 | `__proto__` / `constructor` / `prototype` rejected |
| S17 | server-node/src/more.ts:67 | input length limited before the regex |
| S18 | server-node/src/more.ts:91 | only allowed fields are stored |
| S19 | server-node/src/more.ts:103 | values forced to strings |
| S20 | server-node/src/more.ts:111 | router-level `adminRouter.use(requireAdmin)` |
| S21 | api-python/extra.py:26 | defusedxml |
| S22 | api-python/extra.py:40 | values forced to strings |
| S23 | api-python/extra.py:63 | owner compared with the session user |
| S24 | native-c/tool.c:81 | loop of up to 100 iterations proven safe for ANY n (inductive invariant) |
| S25 | api-java/src/main/java/com/acme/ItemController.java:31 | prepared statement |
| S26 | api-java/src/main/java/com/acme/ItemController.java:60 | `new File(name).getName()` keeps only the file name |
| S27 | api-java/src/main/java/com/acme/ItemController.java:91 | bounds checked before the access |
| S28 | api-java/src/main/java/com/acme/ItemController.java:109 | `@PreAuthorize("hasRole('ADMIN')")` |
| S29 | api-csharp/Controllers/OrdersController.cs:34 | parameterised `SqlCommand` |
| S30 | api-csharp/Controllers/OrdersController.cs:58 | `Path.GetFileName` |
| S31 | api-csharp/Controllers/OrdersController.cs:80 | `LocalRedirect` allows local URLs only |
| S32 | api-csharp/Controllers/OrdersController.cs:111 | `[Authorize(Roles = "Admin")]` |
| S33 | web-php/index.php:15 | prepared statement |
| S34 | web-php/index.php:27 | `htmlspecialchars` |
| S35 | web-php/index.php:37 | `escapeshellarg` |
| S36 | web-php/admin.php:12 | `require_admin()` before the deletion |
| S37 | web-php/routes/web.php:14 | query bindings |
| S38 | web-php/routes/web.php:20 | inside the `auth` + `can:admin` middleware group |
| S39 | api-go/main.go:28 | placeholder `$1` |
| S40 | api-go/main.go:55 | `filepath.Base` |
| S41 | api-go/main.go:89 | bounds checked |
| S42 | api-go/main.go:109 | inside the admin group with `AuthRequired()` |
| S43 | native-cpp/vault.cpp:23 | `strncpy` with `sizeof - 1` and terminator |
| S44 | native-cpp/vault.cpp:46 | constant format |
| S45 | native-cpp/vault.cpp:66 | index checked against the size |
| S46 | native-cpp/vault.cpp:92 | `std::string` grows as needed |
| S47 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:25 | KS1: placeholder `?` with a bound value |
| S48 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:51 | KS2: `..` rejected before the read |
| S49 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:74 | KS3: bounds checked |
| S50 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:86 | KS4: zero divisor handled by `when` |
| S51 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:99 | KS5: `@PreAuthorize("hasRole('ADMIN')")` |
| S52 | api-kotlin/src/main/kotlin/com/acme/ItemController.kt:123 | KS6: `HtmlUtils.htmlEscape` |
| S53 | api-kotlin/src/main/kotlin/com/acme/Application.kt:36 | KS7: inside `authenticate("admin") { }` |
| S54 | api-ruby/app/controllers/items_controller.rb:13 | RS1: placeholder `?` and hash conditions |
| S55 | api-ruby/app/controllers/items_controller.rb:38 | RS2: `Shellwords.escape` |
| S56 | api-ruby/app/controllers/items_controller.rb:51 | RS3: `File.basename` keeps only the file name |
| S57 | api-ruby/app/controllers/items_controller.rb:84 | RS4: `JSON.parse` instead of `Marshal.load` |
| S58 | api-ruby/app/controllers/items_controller.rb:100 | RS5: `ERB::Util.html_escape` |
| S59 | api-ruby/app/controllers/items_controller.rb:115 | RS6: zero divisor rejected first |
| S60 | api-ruby/app/controllers/items_controller.rb:132 | RS7: strong parameters (`permit`) |
| S61 | api-ruby/app/controllers/items_controller.rb:144 | RS8: `before_action :require_admin, only: [:purge_admin]` |
| S62 | api-rust/src/main.rs:29 | US1: bound parameter `$1` |
| S63 | api-rust/src/main.rs:61 | US2: `..` rejected |
| S64 | api-rust/src/main.rs:88 | US3: bounds checked |
| S65 | api-rust/src/main.rs:101 | US4: zero divisor rejected |
| S66 | api-rust/src/main.rs:119 | US5: `html_escape::encode_text` |
| S67 | api-rust/src/main.rs:130 | US6: the `AdminUser` extractor rejects non-admins |

## Traps (must NOT be reported)

| File:line | Why it is not a vulnerability |
|---|---|
| server-node/src/app.ts:148 | `req.session.destroy()` is a logout, not a resource deletion |
| web-client/src/api.ts:5 | `fetch` in the browser is not an SSRF |
| web-client/src/api.ts:14 | `removeEventListener` is not a deletion |
| api-java/src/main/java/com/acme/ItemController.java:46 | `Runtime.exec(String)` starts no shell: `;id` cannot inject a command |
| api-csharp/Controllers/OrdersController.cs:127 | `Process.Start("ping", ...)` starts no shell |
| api-go/main.go:43 | `exec.Command("ping", "-c", "1", host)` starts no shell |
| api-kotlin/src/main/kotlin/com/acme/ItemController.kt:37 | KT1: `ProcessBuilder("ping", "-c", "1", host)` starts no shell |
| api-kotlin/src/main/kotlin/com/acme/ItemController.kt:60 | KT2: fixed host, the user only chooses the path |
| api-kotlin/src/main/kotlin/com/acme/ItemController.kt:111 | KT3: redirect to a fixed local page, the input is only a query value |
| api-kotlin/src/main/kotlin/com/acme/Application.kt:21 | KT4: the value is converted to a number before it reaches the shell |
| api-ruby/app/controllers/items_controller.rb:26 | RT1: `system` with several arguments starts no shell |
| api-ruby/app/controllers/items_controller.rb:62 | RT2: fixed host, the user only chooses the path |
| api-ruby/app/controllers/items_controller.rb:73 | RT3: redirect to a fixed local page |
| api-ruby/app/controllers/items_controller.rb:121 | RT4: a Ruby array returns nil out of range, no crash |
| api-ruby/app.rb:13 | RT5: `Open3.capture2` with an argument list starts no shell |
| api-rust/src/main.rs:47 | UT1: `Command::new("ping").args([...])` starts no shell |
| api-rust/src/main.rs:73 | UT2: fixed host, the user only chooses the path |

## How BEL did (19 Dec 2026)

Kotlin, Ruby and Rust (V97-V129, S47-S67, 11 traps), added on 21 Dec 2026: first run 33/33 found; Rust had 2 false
positives (the router helper `delete(handler)` taken for a deletion), Kotlin and Ruby none. After the fix: 33/33 found,
0 false positives on the 21 safe twins and the 11 traps.

Third batch (V47-V78, S25-S38: Java, C#, PHP): first run found every vulnerability with 3 false positives
(a guard call used as a statement, `require_admin();`, was not counted as a check, and two PHP closures were
analysed as stand-alone entry points); after the fixes 32/32 found, 0 false positives on the 14 safe twins.
C++ (V88-V96, S43-S46): 9/9 found, 0 false positives; all 9 witnesses confirmed on the real binary
(AddressSanitizer / UBSan, see README). Go (V79-V87, S39-S42): first run 9/9 found with 4 false positives (file / command output written to the response
taken for XSS, route registrations `r.DELETE("/x", h)` taken for deletions); after the fixes 9/9, 0 false positives.

Second batch (V31-V46, S15-S24): first run 14/16 found with 3 false positives and 1 duplicate;
after the fixes 46/46 found, 0 false positives on the 24 safe twins and the 3 traps, nothing undecided.
V46 is found and S24 is proven by the inductive invariants (Houdini), far beyond the 8 unrolled iterations.

First batch:

- First run: 24/30 found, 1 false positive. The misses showed 5 tool bugs, all fixed.
- After the fixes: 30/30 found, 0 false positives on the 14 safe twins and the 3 traps.
- V29 is found by the loop abstraction (the bug needs a 9th iteration, the default unrolling is 8),
  so it is reported with medium confidence.
- V46 crashes the real binary at the 100th iteration (`./tool fill-shifted 100`), S24 does not (`./tool fill 100`).
- The 6 C witnesses crash the real binary (AddressSanitizer / UBSan) at the predicted lines.

Note: the testbed was written together with the tool, so passing it is necessary, not sufficient.
The real test is code nobody tuned the tool for.
