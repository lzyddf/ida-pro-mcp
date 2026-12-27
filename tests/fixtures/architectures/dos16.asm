bits 16
org 0x100
start:
    mov ax, 1
    call sub1
    ret
sub1:
    add ax, 7
    ret
times 32-($-$$) db 0
dw 0x1234
dw 0x5678
dd 0x11223344
