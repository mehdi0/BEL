# BEL testbed

INTENTIONALLY VULNERABLE CODE. Never deploy it, never expose it on a network.
It exists only to check whether BEL finds real bugs and leaves safe code alone.

```
server-node/   Express + PostgreSQL + MongoDB API (TS)      22 vulnerabilities, 14 safe twins, 1 trap
api-python/    Flask + MongoDB API (Python)                16 vulnerabilities, 7 safe twins
native-c/      command-line tool (C)                        7 vulnerabilities, 3 safe twins
web-client/    React code (runs in the browser)            1 vulnerability, 2 traps
api-java/      Spring controller + servlet API (Java)      10 vulnerabilities, 4 safe twins
api-csharp/    ASP.NET Core controller (C#)                 9 vulnerabilities, 4 safe twins
web-php/       plain PHP scripts + Laravel routes (PHP)    13 vulnerabilities, 6 safe twins
api-go/        net/http + gin API (Go)                      9 vulnerabilities, 4 safe twins, 1 trap
native-cpp/    command-line tool (C++)                      9 vulnerabilities, 4 safe twins
api-kotlin/    Spring controller + Ktor routes (Kotlin)    11 vulnerabilities, 7 safe twins, 4 traps
api-ruby/      Rails controller + Sinatra (Ruby)           13 vulnerabilities, 8 safe twins, 5 traps
api-rust/      axum API (Rust)                              9 vulnerabilities, 6 safe twins, 2 traps
```

`server-node/config/settings.ts` also holds 5 fake secrets and 2 placeholders, for the
"Secrets & indicators" option.

Every bug is marked in the code with a comment (`// Vn`, `# Vn`, or `K`, `R`, `U` + number in the Kotlin, Ruby and
Rust folders), every safe twin with `Sn` (`KS`, `RS`, `US`), every trap with `T`.
`ANSWER_KEY.md` lists what a perfect tool should report (file:line), so you can compare.

## Run it

```bash
# from the root of the BEL repository
python3 -m bel analyze examples/testbed      # terminal report
python3 -m bel serve                                            # web app: pick the testbed folder
```

## Confirm the C witnesses on the real binary

```bash
cd examples/testbed/native-c
cc -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=all -o tool tool.c
./tool name "$(python3 -c 'print("0" * 32)')"   # V24 stack-buffer-overflow
./tool store -1                                  # V25 index -1 out of bounds
./tool log '%n%n%n'                              # V26 crash in printf
./tool ratio 0                                   # V27 division by zero
./tool lookup ';echo INJECTION_WORKED'           # V28 command injection
./tool clear 8                                   # V29 index 8 out of bounds (off-by-one)
./tool fill-shifted 100                          # V46 index 100 out of bounds at the 100th iteration
./tool fill 100                                  # S24 no error: proven safe for any n
```

## Confirm the C++ witnesses on the real binary

```bash
cd examples/testbed/native-cpp
g++ -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=all -o vault vault.cpp
./vault owner 0000000000000000          # V88 stack-buffer-overflow in strcpy
./vault deposit -1                      # V89 index -1 out of bounds for type 'int [4]'
./vault backup ';echo INJECTED;'        # V90 prints INJECTED
./vault log '%s%s%s%s%n'                # V91 crash in printf
./vault price -1                        # V92 heap-buffer-overflow (vector operator[])
./vault at -1                           # V93 terminate: std::out_of_range
./vault blob 00000000000000000          # V94 heap-buffer-overflow in memcpy
./vault ratio 0                         # V95 division by zero
echo AAAAAAAAAAAA | ./vault code x      # V96 stack-buffer-overflow (std::cin >> char[8])
./vault owner2 00000000000000000000000  # S43 no error
echo AAAAAAAAAAAAAAAAAAAAAA | ./vault code2 x   # S46 no error
```
(On macOS use clang++ the same way; `-fsanitize=address,undefined` works with Apple clang.)
