# Linux Firewall Manager

A beginner-friendly, menu-driven tool written in **Python 3** that manages the
**UFW (Uncomplicated Firewall)** on Ubuntu. Built as an Operating Systems lab project.

It can: show firewall status, list rules, **block** and **unblock** IP addresses,
**enable** and **disable** the firewall, validate all input, ask for confirmation
before every change, write an activity log, and run in a **safe DEMO mode** that
never touches your real firewall.

---

## Table of contents

1. [Features](#1-features)
2. [Project structure](#2-project-structure)
3. [What every file does](#3-what-every-file-does)
4. [How the files talk to each other](#4-how-the-files-talk-to-each-other)
5. [Step-by-step installation on Ubuntu](#5-step-by-step-installation-on-ubuntu)
6. [Open the project in VS Code](#6-open-the-project-in-vs-code)
7. [Virtual environment explained](#7-virtual-environment-explained)
8. [Running the application](#8-running-the-application)
9. [Testing every feature](#9-testing-every-feature)
10. [Running the automatic tests](#10-running-the-automatic-tests)
11. [Safety notes](#11-safety-notes)
12. [Troubleshooting](#12-troubleshooting)
13. [Viva preparation: concepts and likely questions](#13-viva-preparation)

---

## 1. Features

| Feature | Menu option | Real UFW command used behind the scenes |
|---|---|---|
| Show firewall status | 1 | `ufw status verbose` |
| List firewall rules (numbered) | 2 | `ufw status numbered` |
| Block an IP address | 3 | `ufw insert 1 deny from <ip>` (or `ufw deny from <ip>`) |
| Unblock an IP address | 4 | `ufw delete deny from <ip>` |
| View blocked IPs | 5 | `ufw show added` |
| Enable firewall | 6 | `ufw --force enable` |
| Disable firewall | 7 | `ufw disable` |
| View activity log | 8 | reads `logs/firewall_manager.log` |
| Safe DEMO mode | `--demo` | none: simulated, nothing real changes |

Safety and quality features:

* **IP validation** (IPv4, IPv6 and ranges like `192.168.1.0/24`) using Python's `ipaddress` module.
* **Refuses dangerous targets**: loopback (`127.0.0.1`), `0.0.0.0`, multicast, and huge ranges (like `0.0.0.0/0`).
* **Confirmation prompt** (`y/n`) before enabling, disabling, blocking and unblocking.
* Warns if you are about to block **your own computer's** address.
* Friendly **error handling**: the menu never crashes; problems are shown as `[ERROR]` messages.
* **No shell injection possible**: commands are run as a list, never as a text string.
* Everything is **logged** with a date and time.
* **62 automatic tests** that never touch the real firewall.
* **Zero external Python packages.**

---

## 2. Project structure

```
linux_firewall_manager/
├── main.py                 <- START HERE: the file you run
├── config.py               <- settings (file locations, time limits)
├── firewall/               <- the "package" holding all the program parts
│   ├── __init__.py
│   ├── cli.py              <- the text menu (what you see and type into)
│   ├── manager.py          <- the "brain": rules + validation + logging
│   ├── base.py             <- the contract every backend must follow
│   ├── ufw_backend.py      <- controls the REAL UFW firewall
│   ├── demo_backend.py     <- a SAFE pretend firewall for practice/tests
│   ├── validators.py       <- checks IP addresses and answers are valid
│   ├── logger.py           <- writes the activity log
│   └── exceptions.py       <- our own error types
├── test_firewall.py        <- 62 automatic tests
├── setup.sh                <- one-time installer for Ubuntu
├── run.sh                  <- starts the program (or the tests)
├── requirements.txt        <- Python packages needed (none!)
├── .gitignore              <- files Git should ignore
├── README.md               <- this guide
├── logs/                   <- the activity log is created here
└── data/                   <- the demo firewall's saved state goes here
```

---

## 3. What every file does

In plain language:

| File | Purpose (beginner-friendly) |
|---|---|
| **main.py** | The doorway. When you type `python3 main.py`, this file reads your options (`--demo`), picks the right firewall "backend", connects all the parts together, and starts the menu. |
| **config.py** | A settings page: where the log file lives, how long to wait for a command, etc. Other files read their settings from here. |
| **firewall/cli.py** | The "face" of the program. It prints the menu, asks questions, asks "are you sure? [y/n]", and prints results. It does **not** control the firewall itself; it asks the manager to do that. |
| **firewall/manager.py** | The "brain". It checks the IP address, makes sure you are not blocking something twice or unblocking something that is not blocked, tells the backend to act, and writes the result to the log. |
| **firewall/base.py** | A list of promises ("an abstract class"). Any backend must offer: `enable`, `disable`, `block_ip`, `unblock_ip`, etc. This lets the manager treat the real and demo firewalls identically. |
| **firewall/ufw_backend.py** | The "hands" for the real firewall. It runs real UFW commands (with `sudo`) through Python's `subprocess` module and reads the answers. |
| **firewall/demo_backend.py** | A pretend firewall. It keeps "on/off" and a list of blocked IPs in `data/demo_state.json`. Perfect for practising or presenting without any risk. |
| **firewall/validators.py** | The "security guard". It checks every IP address and every y/n or menu answer before anything is used. |
| **firewall/logger.py** | The "diary". It writes what happened (and what failed) into `logs/firewall_manager.log`. |
| **firewall/exceptions.py** | Our own error names (`ValidationError`, `BackendError`, ...) so each problem can be reported with a clear, friendly message. |
| **firewall/__init__.py** | An (almost) empty file that tells Python "this folder is a package you can import from". |
| **test_firewall.py** | 62 automatic checks that prove the program works. They use only the fake firewall, so they are 100% safe. |
| **setup.sh** | Installs Python, pip, venv and UFW, creates the virtual environment. Run once. |
| **run.sh** | A shortcut that activates the virtual environment and starts the program (or the tests). |
| **requirements.txt** | The list of extra Python packages. Ours is empty because we only use what Python already includes. |
| **.gitignore** | Tells Git not to upload junk (virtual environment, logs, caches). |
| **logs/** and **data/** | Folders where the log and the demo state are saved. |

---

## 4. How the files talk to each other

Python files "talk" using `import`. When a file writes `from firewall.manager import FirewallManager`, it borrows the `FirewallManager` class from `firewall/manager.py`.

**Layers (top calls down):**

```
        you (keyboard)
              │
              ▼
   ┌────────────────────┐
   │      main.py       │  decides: demo or real? builds the parts
   └─────────┬──────────┘
             │ creates
             ▼
   ┌────────────────────┐
   │   firewall/cli.py  │  menu, questions, confirmations
   └─────────┬──────────┘
             │ calls
             ▼
   ┌────────────────────┐        uses        ┌─────────────────────┐
   │ firewall/manager.py│ ─────────────────► │ validators.py       │ checks input
   │   (the brain)      │ ─────────────────► │ logger.py           │ writes the log
   └─────────┬──────────┘                    └─────────────────────┘
             │ calls the same methods on either of:
     ┌───────┴────────────────────┐
     ▼                            ▼
┌──────────────────┐    ┌──────────────────┐
│ ufw_backend.py   │    │ demo_backend.py  │      both follow base.py
│ runs `sudo ufw`  │    │ fake, JSON file  │
└────────┬─────────┘    └──────────────────┘
         ▼
   real UFW firewall  (Ubuntu kernel's netfilter)
```

**Example: you choose "3. Block an IP address" and type `203.0.113.9`:**

1. `cli.py` asks for the IP and calls `validate_ip_for_blocking()` (**validators.py**), which rejects bad input.
2. `cli.py` asks "Really block ...? [y/n]".
3. On `y`, `cli.py` calls `manager.block_ip("203.0.113.9")`.
4. `manager.py` validates again, checks it is not already blocked, then calls `backend.block_ip(...)`.
5. `ufw_backend.py` runs `sudo ufw insert 1 deny from 203.0.113.9` (in demo mode `demo_backend.py` just updates its JSON file).
6. `manager.py` writes "Block IP ... OK" to the log (**logger.py**) and returns to `cli.py`, which prints `[OK] ... is now blocked.`
7. If anything fails, an exception from **exceptions.py** travels up and `cli.py` prints it as `[ERROR] ...`.

Why two backends behind one contract? It is called the **Strategy / polymorphism** pattern: the manager does not care *which* firewall it controls, so the same code works for real and for demo. It also makes testing safe.

---

## 5. Step-by-step installation on Ubuntu

> Everything below happens **inside your Ubuntu virtual machine** (VirtualBox).

### 5.1 Get the project folder into Ubuntu

The ZIP was downloaded on Windows, but your project must live inside Ubuntu. Easiest options:

* **Option A (easiest):** inside Ubuntu, open Firefox, log into claude.ai, and download the ZIP again. It lands in `~/Downloads`.
* **Option B:** in VirtualBox menu: *Devices → Drag and Drop → Bidirectional*, then drag the ZIP from Windows onto the Ubuntu desktop (needs Guest Additions).
* **Option C:** email the ZIP to yourself and download it inside Ubuntu.

### 5.2 Open the Ubuntu Terminal

Press **Ctrl + Alt + T**.

### 5.3 Unzip the project

```bash
sudo apt update
sudo apt install -y unzip
cd ~/Downloads
unzip linux_firewall_manager.zip -d ~/
cd ~/linux_firewall_manager
ls
```

`ls` should show `main.py  firewall  README.md  setup.sh ...`.
(If you saved the ZIP somewhere else, `cd` to that folder first.)

### 5.4 Run the one-time setup

```bash
bash setup.sh
```

It installs `python3`, `python3-venv`, `python3-pip`, `ufw`, creates the virtual environment and prints the versions. Type your Ubuntu password when asked (nothing appears while typing; that is normal).

### 5.5 Prefer to install manually? (what setup.sh does)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip ufw
cd ~/linux_firewall_manager
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
mkdir -p logs data
```

Verify the installs:

```bash
python3 --version        # Python 3.8 or newer
ufw --version
sudo ufw status          # "Status: inactive" is normal on a fresh Ubuntu
```

---

## 6. Open the project in VS Code

**Method 1 (from the terminal; easiest):**

```bash
cd ~/linux_firewall_manager
code .
```

**Method 2 (from the VS Code window):** *File → Open Folder…* → choose `linux_firewall_manager` → **OK** → click **Yes, I trust the authors**.

**Open VS Code's built-in terminal:** menu *Terminal → New Terminal* (or press **Ctrl + `**). It opens already inside the project folder. You can run every command in this guide there.

**(Optional) Make VS Code use the virtual environment:** press **Ctrl + Shift + P**, type `Python: Select Interpreter`, and choose the one marked `./venv/bin/python`. If the Python extension is not installed, VS Code will offer it; click **Install**.

---

## 7. Virtual environment explained

A **virtual environment** is a private box for a project's Python packages, so projects never interfere with each other or with Ubuntu's own Python. This project needs no extra packages, but using a venv is good practice and `setup.sh` does it for you.

```bash
# CREATE it (only once; setup.sh already did this)
cd ~/linux_firewall_manager
python3 -m venv venv

# ACTIVATE it (every time you open a new terminal)
source venv/bin/activate
```

When active, your prompt starts with `(venv)`.

```bash
# DEACTIVATE it
deactivate
```

You do not have to activate it by hand if you use `run.sh`; the script does it for you.

---

## 8. Running the application

Always run commands from inside the project folder (`cd ~/linux_firewall_manager`).

### 8.1 Safe DEMO mode (start here!)

```bash
bash run.sh --demo
```

(Same as `source venv/bin/activate` then `python3 main.py --demo`.)
No sudo, no real changes. Perfect for practising and for presentations.

Reset the demo firewall to a clean state any time:

```bash
bash run.sh --reset-demo
```

### 8.2 REAL mode (controls the real UFW firewall)

```bash
bash run.sh
```

It asks for your Ubuntu (sudo) password once at the start. Every menu action then runs a real `ufw` command.

### 8.3 Menu

```
================ MAIN MENU ================
  1. Show firewall status
  2. List firewall rules
  3. Block an IP address
  4. Unblock an IP address
  5. View blocked IP addresses
  6. Enable firewall
  7. Disable firewall
  8. View activity log
  0. Exit
===========================================
```

Type a number and press **Enter**. Press **Enter on an empty line** at an IP prompt to cancel. **Ctrl + C** also exits safely.

---

## 9. Testing every feature

### 9.1 Demo-mode checklist (safe)

Start with `bash run.sh --reset-demo` and then `bash run.sh --demo`.

| # | What to type | Expected result |
|---|---|---|
| 1 | `1` | `Status: inactive` |
| 2 | `6`, then `y` | `[OK] The firewall is now ENABLED.` |
| 3 | `6` again | `The firewall is already enabled.` |
| 4 | `1` | `Status: active` plus a table |
| 5 | `3`, `203.0.113.9`, `y` | `[OK] 203.0.113.9 is now blocked.` |
| 6 | `3`, `203.0.113.9` | `already blocked. Nothing to do.` (duplicate check) |
| 7 | `3`, `203.0.113.0/24`, `y` | a whole range is blocked |
| 8 | `3`, `999.1.1.1` | `[ERROR] ... is not a valid IP address` |
| 9 | `3`, `abc` | `[ERROR] ... not a valid IP address` |
| 10 | `3`, `127.0.0.1` | `[ERROR] ... loopback address` (refused) |
| 11 | `3`, `0.0.0.0/0` | `[ERROR] ... not allowed` (refused) |
| 12 | `3`, `203.0.113.50`, `n` | `Cancelled. Nothing was changed.` |
| 13 | `3`, `203.0.113.50`, `maybe`, then `n` | asks again: `Please type 'y' for yes or 'n' for no.` |
| 14 | `2` | numbered list of the rules |
| 15 | `5` | list of blocked IPs |
| 16 | `4`, `203.0.113.9`, `y` | `[OK] ... is no longer blocked.` |
| 17 | `4`, `8.8.8.8` | `is not blocked. Nothing to do.` |
| 18 | `7`, `y` | warning, then `The firewall is now DISABLED.` |
| 19 | `8` | shows the log entries |
| 20 | `99` or `abc` | `[!] ... is not a menu option` |
| 21 | `0` | `Goodbye!` |

Quit, run `bash run.sh --demo` again and choose `5`: your blocked IPs are still there (the demo remembers).

### 9.2 Real-mode checklist (uses the real UFW)

Open **two** terminals: Terminal A runs the program, Terminal B verifies with UFW directly.

**Terminal A:**
```bash
cd ~/linux_firewall_manager
bash run.sh
```

**Test IPs:** use `203.0.113.9`. It belongs to a reserved documentation range (RFC 5737) that is never used on the real internet, so blocking it can never hurt you.

| Step | Terminal A (program) | Terminal B (proof) |
|---|---|---|
| 1. Status | `1` | `sudo ufw status verbose` (same information) |
| 2. Enable | `6`, `y` | `sudo ufw status` -> `Status: active` |
| 3. Block | `3`, `203.0.113.9`, `y` | `sudo ufw status numbered` -> a `DENY IN 203.0.113.9` rule |
| 4. List | `2` and `5` | compare with `sudo ufw status numbered` |
| 5. Unblock | `4`, `203.0.113.9`, `y` | `sudo ufw status numbered` -> rule is gone |
| 6. Disable | `7`, `y` | `sudo ufw status` -> `Status: inactive` |
| 7. Log | `8` | `cat logs/firewall_manager.log` |

Also try a wrong IP such as `abc`; the program refuses it without ever calling UFW.

> **Note:** UFW can store rules while the firewall is *inactive*. If you block an IP while the firewall is off, the program tells you the rule only takes effect after you enable the firewall (option 6).

### 9.3 Check the log

```bash
cat logs/firewall_manager.log
```

---

## 10. Running the automatic tests

```bash
cd ~/linux_firewall_manager
bash run.sh --test
```

or without the helper script:

```bash
python3 -m unittest -v test_firewall
```

Expected ending:

```
Ran 62 tests in 0.0xxs
OK
```

What is tested:

| Test group | What it proves |
|---|---|
| `TestValidators` | valid/invalid IPv4, IPv6, ranges, injection attempts like `1.1.1.1; rm -rf /`, dangerous targets, y/n and menu parsing |
| `TestDemoBackend` | enable/disable, block/unblock, saving between runs, corrupt file handling, reset |
| `TestManager` | duplicate blocking, unblocking a missing rule, enable/disable twice, IPv6, own-address detection, logging |
| `TestUfwBackend` | the exact UFW commands built (with a fake UFW), `sudo` handling, parsing `ufw show added`, failed/timeout/missing UFW errors |
| `TestCLI` | a scripted "fake user" going through the menu: confirmations, cancel, invalid input, error handling |

These tests never change your real firewall.

---

## 11. Safety notes

* **Use DEMO mode first.** Only use real mode once you are comfortable.
* The firewall in your VM is only protecting the VM. It is fine to enable/disable it while practising.
* Do **not** run the program over SSH and block the IP you are connected from, or you will lock yourself out (the program warns you if you try to block your own address).
* Enabling UFW on a fresh Ubuntu blocks **incoming** connections by default and allows outgoing ones, so normal web browsing keeps working.
* The program never uses `shell=True` and never builds commands by gluing text together.
* Real firewall changes need administrator rights, so the program asks for your `sudo` password. It never stores the password.

---

## 12. Troubleshooting

| Problem | Fix |
|---|---|
| `bash: unzip: command not found` | `sudo apt install -y unzip` |
| `UFW is not installed` | `sudo apt install -y ufw` (or use `--demo`) |
| `ModuleNotFoundError: No module named 'firewall'` or `'config'` | You are in the wrong folder. Run `cd ~/linux_firewall_manager` first and start with `python3 main.py` or `bash run.sh` |
| `The virtual environment was not created because ensurepip is not available` | `sudo apt install -y python3-venv`, then delete the `venv` folder (`rm -rf venv`) and re-run `bash setup.sh` |
| `Could not get administrator (sudo) rights` | Wrong password, or your user is not an administrator. Use `--demo`, or log in as the Ubuntu user created during installation |
| `Permission denied` when running `./run.sh` | Use `bash run.sh`, or `chmod +x run.sh setup.sh` |
| Menu says `UFW command failed: ...` | The message is UFW's own explanation. Check with `sudo ufw status` |
| Want to start over in demo mode | `bash run.sh --reset-demo` |
| `code: command not found` | Open VS Code from the Ubuntu app menu, then *File → Open Folder* |

---

## 13. Viva preparation

### Key Operating Systems concepts this project demonstrates

* **Firewall:** software that decides which network packets are allowed in or out of the computer, based on rules.
* **Netfilter / iptables / UFW:** the Linux kernel has a packet filter called *netfilter*. `iptables`/`nftables` configure it, and **UFW** is a simpler front-end for them. Our program is a front-end for UFW.
* **Process creation:** `subprocess.run([...])` asks the OS to create a new process (`ufw`) and returns its output and exit code. Under the hood this uses `fork()`/`exec()` system calls.
* **Privileges (user vs root) and `sudo`:** changing the firewall is a privileged operation; normal users may not do it. `sudo` runs one command as root.
* **Exit codes:** every process ends with a number; `0` = success, anything else = failure. We use this to detect UFW errors.
* **Files and persistence:** the log file and the demo state JSON file.
* **Timeouts:** a hung command is stopped after 30 seconds.

### Design concepts

* **Modular architecture / separation of concerns:** menu, logic, validation, logging and firewall access are in separate files.
* **Abstraction and polymorphism:** `FirewallBackend` defines the interface; `UfwBackend` and `DemoBackend` implement it.
* **Custom exceptions** for clean error handling.
* **Input validation / security:** whitelist of characters, `ipaddress` module, refuse dangerous targets, no shell injection.
* **Testability:** a fake backend and a fake command runner mean tests never touch the real firewall.

### Likely questions with short answers

**Q: What does your project do?** It is a menu-driven program that manages the Ubuntu UFW firewall: status, list rules, block/unblock IPs, enable/disable the firewall, with validation, confirmation and logging.

**Q: What is UFW?** Uncomplicated Firewall, Ubuntu's simple command-line front-end for the kernel's netfilter packet filter.

**Q: How does Python control UFW?** With the `subprocess` module, which starts `sudo ufw ...` as a child process and reads its output.

**Q: Why is there a demo mode?** So the program can be demonstrated and tested without risking the real firewall or needing administrator rights.

**Q: How do you stop invalid input?** Every IP passes `validators.py`, which allows only valid characters, parses it with Python's `ipaddress` module, and rejects loopback, `0.0.0.0`, multicast and giant ranges.

**Q: How do you prevent command injection?** Commands are passed to `subprocess.run` as a list (not a shell string) and the IP is validated first, so something like `1.1.1.1; rm -rf /` is rejected, and could never be executed as a command anyway.

**Q: Why do you insert deny rules at position 1?** UFW checks rules top to bottom and uses the first match. A deny rule placed *after* an allow rule could never take effect, so we insert blocks first.

**Q: Why `--force enable`?** UFW normally asks its own "Proceed (y|n)?" question. Our menu has already asked the user to confirm, so `--force` avoids a second, hidden prompt that would hang the program.

**Q: What is the difference between enabling and having rules?** Rules can exist while the firewall is off; they only filter traffic once it is enabled.

**Q: How are the files connected?** `main.py` creates a backend, gives it to `FirewallManager`, gives the manager to `FirewallCLI`, and runs the menu. See section 4.

**Q: How did you test it?** 62 automatic `unittest` tests plus the manual checklists in section 9.

**Q: Possible improvements?** Allow/deny specific ports, rate-limiting, application profiles, a graphical interface, remote management.

### Live demo script (about 3 minutes)

1. `bash run.sh --test` -> shows `OK`.
2. `bash run.sh --reset-demo`, then `bash run.sh --demo`.
3. Enable the firewall (6), block `203.0.113.9` (3), show an invalid IP being rejected, list rules (2), unblock (4), view the log (8).
4. *(Optional, real mode)* `bash run.sh`, repeat, and prove it with `sudo ufw status numbered` in a second terminal.

---

*Linux Firewall Manager v1.0.0 - Operating Systems lab project.*
