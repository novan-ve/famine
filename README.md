# Famine

Parisitic malware written in x86-64 assembly as a college project. Famine infects ELF64 binaries by appending itself and converting a `PT_NOTE` segment to `PT_LOAD`, redirecting execution through the virus before returning to the original entry point. It includes anti-debugging via `ptrace` and marks infected files with a signature to avoid re-infection.

## Usage

**Build:**
```sh
make
```

**Set up test targets** (the virus operates on `/tmp/test` and `/tmp/test2`):
```sh
mkdir -p /tmp/test /tmp/test2
cp <some_elf64_binary> /tmp/test/
cp <some_elf64_binary> /tmp/test2/
```

**Run:**
```sh
./Famine
```

Famine will infect all ELF64 binaries found in `/tmp/test` and `/tmp/test2`. Running an infected binary will trigger the virus on those same directories before executing the original program.

## Example

Copy two binaries for the test, a simple print script and /bin/ls.
```sh
# ls -al /tmp/test
total 16
drwxr-xr-x 2 root root 4096 May 24 08:07 .
drwxrwxrwt 13 root root 4096 May 24 08:08 ..
-rwxr-xr-x 1 root root 6712 May 24 08:11 sample

# /tmp/test/sample
Hello, World!

# file /tmp/test/sample
/tmp/test/sample: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /
lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.32, BuildID[sha1]=938[...]10b, not stripped

# strings /tmp/test/sample | grep "novan-ve"

# cp /bin/ls /tmp/test2/

# ls -al /tmp/test2
total 132
drwxr-xr-x 2 root root 4096 May 24 08:11 .
drwxrwxrwt 14 root root 4096 May 24 08:11 ..
-rwxr-xr-x 1 root root 126480 May 24 08:12 ls

# file /tmp/test2/ls
/ tmp/test2/ls: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /
lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.32, BuildID[sha1]=67e[...]281, stripped
```

Run Famine:
```sh
# ./Famine

# strings /tmp/test/sample | grep "novan-ve"
Famine version 1.0 (c)oded by novan-ve

# /tmp/test/sample
Hello, World!

# strings /tmp/test2/ls | grep "novan-ve"
Famine version 1.0 (c)oded by novan-ve

# /tmp/test2/ls -la /tmp/test2/
total 132
drwxr-xr-x 2 root root 4096 May 24 08:11 .
drwxrwxrwt 14 root root 4096 May 24 08:17 ..
-rwxr-xr-x 1 root root 126480 May 24 08:12 ls
```

Both the binaries have been infected. Create a clean test binary. Running the infected ls will reinfect it, no famine required.
```sh
# gcc -m64 ~/sample.c -o /tmp/test/sample

# ls -al /tmp/test
total 16
drwxr-xr-x 2 root root 4096 May 24 08:07 .
drwxrwxrwt 13 root root 4096 May 24 08:08 ..
-rwxr-xr-x 1 root root 6712 May 24 08:12 sample

# /tmp/test/sample
Hello, World!

# file /tmp/test/sample
/tmp/test/sample: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /
lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.32, BuildID[sha1]=93866
e4ce7a2fe18506bd6c6218e413156a8d10b, not stripped

# strings /tmp/test/sample | grep "novan-ve"

# /tmp/test2/ls -la /tmp/test2/
total 132
drwxr-xr-x 2 root root 4096 May 24 08:11 .
drwxrwxrwt 14 root root 4096 May 24 08:17 ..
-rwxr-xr-x 1 root root 126480 May 24 08:12 ls

# strings /tmp/test/sample | grep "novan-ve"
Famine version 1.0 (c)oded by novan-ve
```

