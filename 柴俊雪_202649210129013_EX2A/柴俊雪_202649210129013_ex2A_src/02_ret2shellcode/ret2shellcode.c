/*
 * 实验 2A - ret2shellcode 靶机源码 (32 位)
 * 说明：CTF-wiki 官方 ret2shellcode-example 依赖旧内核将 bss 段映射为 rwx，
 *       在新版内核中该页不再可执行。这里按官方「另一个例子」的思路，用
 *       mprotect() 在运行时把 buf2 所在页动态修改为 rwx，并泄露 buf2 地址，
 *       从而在现代系统上复现 ret2shellcode。
 * 编译：gcc -m32 -fno-stack-protector -no-pie -z execstack -o ret2shellcode ret2shellcode.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

char buf2[100];   // 位于 bss 段，运行时通过 mprotect 设为 rwx

int main(void) {
    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);

    // 将 buf2 所在页对齐后设为可读可写可执行
    void *addr = (void *)((unsigned)buf2 & ~(getpagesize() - 1));
    if (mprotect(addr, getpagesize(), PROT_READ | PROT_WRITE | PROT_EXEC) >= 0) {
        puts("No system for you this time !!!");
        printf("buf2 address: %p\n", buf2);     // 泄露 buf2 地址
        char src[104];
        gets(src);                             // 栈溢出漏洞
        strncpy(buf2, src, 0x64u);             // 把输入前 100 字节复制到 rwx 的 buf2
        printf("bye bye ~");
    }
    return 0;
}
