; ===========================================================================
;  banner.asm - prints the WebMisconfigurationScanner banner
;  Part of WebMisconfigurationScanner by mrdineshpathro.
;  AUTHORIZED TESTING ONLY.
;
;  Language: NASM, x86-64 Linux, pure syscalls (no libc).
;  Build:    nasm -f elf64 -o build/banner.o modules/banner/banner.asm
;            ld -o build/banner build/banner.o
;            (or simply: make asm)
;  Run:      ./build/banner               plain ASCII banner
;            ./build/banner --json        same text inside a JSON object
;            ./build/banner --file PATH   write the banner to PATH
;
;  The text is byte-identical to wmscore/banner.py:BANNER_ART; tools/check_banner.sh
;  and tests/check_modules.sh verify that.
; ===========================================================================

BITS 64
default rel                         ; RIP-relative addressing everywhere

; --- syscall numbers (x86-64 Linux) ----------------------------------------
%define SYS_WRITE 1
%define SYS_OPEN  2
%define SYS_CLOSE 3
%define SYS_EXIT  60

%define STDOUT      1
%define O_WRONLY_CREAT_TRUNC 0x241  ; O_WRONLY | O_CREAT | O_TRUNC
%define MODE_0644   644q          ; octal 0644 (NASM 'q' = octal suffix)

section .text
global _start

_start:
        ; rsp -> [argc][argv0][argv1]...
        mov     r12, [rsp]              ; argc
        lea     r13, [rsp + 8]          ; &argv[0]
        xor     r14, r14                ; mode: 0 plain, 1 json, 2 file
        xor     r15, r15                ; filename (mode 2)

        cmp     r12, 2
        jl      .print                  ; no arguments -> plain banner

        mov     rdi, [r13 + 8]          ; argv[1]
        lea     rsi, [json_flag]
        call    strcmp
        test    rax, rax
        jz      .set_json

        mov     rdi, [r13 + 8]
        lea     rsi, [file_flag]
        call    strcmp
        test    rax, rax
        jz      .set_file
        jmp     .print

.set_json:
        mov     r14, 1
        jmp     .print

.set_file:
        mov     r14, 2
        cmp     r12, 3
        jl      .print                  ; --file without a path: fall back
        mov     r15, [r13 + 16]         ; argv[2] = output path
        jmp     .print

.print:
        cmp     r14, 1
        je      .print_json
        cmp     r14, 2
        je      .print_file

        lea     rsi, [banner_text]
        mov     rdx, banner_len
        call    write_stdout
        jmp     .exit_ok

; ---- {"banner":"...\n..."} ------------------------------------------------
.print_json:
        lea     rsi, [json_prefix]
        mov     rdx, json_prefix_len
        call    write_stdout

        lea     rbx, [banner_text]      ; read pointer
.json_loop:
        mov     al, [rbx]
        test    al, al
        jz      .json_done
        cmp     al, 10                  ; newline -> \n escape
        je      .json_nl
        mov     [scratch], al
        lea     rsi, [scratch]
        mov     rdx, 1
        call    write_stdout
        inc     rbx
        jmp     .json_loop
.json_nl:
        lea     rsi, [newline_escape]
        mov     rdx, 2
        call    write_stdout
        inc     rbx
        jmp     .json_loop
.json_done:
        lea     rsi, [json_suffix]
        mov     rdx, json_suffix_len
        call    write_stdout
        jmp     .exit_ok

; ---- write the banner to argv[2] -----------------------------------------
.print_file:
        mov     rax, SYS_OPEN
        mov     rdi, r15
        mov     rsi, O_WRONLY_CREAT_TRUNC
        mov     rdx, MODE_0644
        syscall
        test    rax, rax
        js      .exit_err               ; open failed -> exit 1
        mov     rbx, rax                ; fd

        mov     rax, SYS_WRITE
        mov     rdi, rbx
        lea     rsi, [banner_text]
        mov     rdx, banner_len
        syscall

        mov     rax, SYS_CLOSE
        mov     rdi, rbx
        syscall
        jmp     .exit_ok

.exit_ok:
        mov     rax, SYS_EXIT
        xor     rdi, rdi
        syscall

.exit_err:
        mov     rax, SYS_EXIT
        mov     rdi, 1
        syscall

; ---------------------------------------------------------------------------
; write_stdout: rsi = buffer, rdx = length. Clobbers rax, rdi, rcx, r11.
; ---------------------------------------------------------------------------
write_stdout:
        mov     rax, SYS_WRITE
        mov     rdi, STDOUT
        syscall
        ret

; ---------------------------------------------------------------------------
; strcmp: rdi = a, rsi = b -> rax = 0 when equal, 1 otherwise.
; ---------------------------------------------------------------------------
strcmp:
        xor     rcx, rcx
.loop:
        mov     al, [rdi + rcx]
        mov     dl, [rsi + rcx]
        cmp     al, dl
        jne     .diff
        test    al, al
        jz      .equal
        inc     rcx
        jmp     .loop
.diff:
        mov     rax, 1
        ret
.equal:
        xor     rax, rax
        ret

; ---------------------------------------------------------------------------
section .data
json_flag:      db "--json", 0
file_flag:      db "--file", 0

json_prefix:    db '{"banner":"'
json_prefix_len equ $ - json_prefix

; NOTE: NASM only interprets escapes in backtick strings, so single quotes
; give the two literal characters  \  and  n  - exactly the JSON escape we
; need for the --json mode.
newline_escape: db '\n'

json_suffix:    db '"}', 10
json_suffix_len equ $ - json_suffix

banner_text:
        db "==========================================", 10
        db "  WEB MISCONFIGURATION SCANNER", 10
        db "  Made by: mrdineshpathro", 10
        db "  GitHub:        https://github.com/mrdineshpathro", 10
        db "  Instagram:     https://www.instagram.com/mr_dineshpatro", 10
        db "  Buy Me a Coffee: buymeacoffee.com/mrdineshpathro", 10
        db "==========================================", 10
banner_len equ $ - banner_text

section .bss
scratch:        resb 1
