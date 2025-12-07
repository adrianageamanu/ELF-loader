// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	if (((char *)elf_contents)[0] != 127 || ((char *)elf_contents)[1] != 'E' ||
		((char *)elf_contents)[2] != 'L' || ((char *)elf_contents)[3] != 'F') {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}

	if (((char *)elf_contents)[4] != 2) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf_contents;
	uintptr_t load_base = 0;

	if (ehdr->e_type == ET_DYN) {
		void *pie_base = mmap(NULL, 4 * 1024 * 1024, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		load_base = (uintptr_t)pie_base;
		munmap(pie_base, 4 * 1024 * 1024);
	}

	long page_size = sysconf(_SC_PAGESIZE);
	Elf64_Phdr *phdr = (Elf64_Phdr *)((char *)elf_contents + ehdr->e_phoff);

	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type != PT_LOAD)
			continue;

		uintptr_t vaddr = phdr[i].p_vaddr + load_base;
		uintptr_t start = vaddr & ~(page_size - 1);
		uintptr_t end = ((vaddr + phdr[i].p_memsz + page_size - 1) & ~(page_size - 1));
		size_t size = end - start;

		void *mem = mmap((void *)start, size,
						 PROT_READ | PROT_WRITE | PROT_EXEC,
						 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

		memcpy((void *)vaddr, (char *)elf_contents + phdr[i].p_offset, phdr[i].p_filesz);

		int prot = 0;

		if (phdr[i].p_flags & PF_R)
			prot |= PROT_READ;
		if (phdr[i].p_flags & PF_W)
			prot |= PROT_WRITE;
		if (phdr[i].p_flags & PF_X)
			prot |= PROT_EXEC;
		if (mprotect((void *)start, size, prot) == -1)
			exit(1);
	}

	int envc = 0;

	while (envp[envc])
		envc++;

	void *stack = mmap(NULL, 8 * 1024 * 1024, PROT_READ | PROT_WRITE,
					   MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
	char **sp = (char **)((char *)stack + 8 * 1024 * 1024);

	sp = (char **)((unsigned long)sp & ~0xF);

	char **arg_ptrs = malloc(sizeof(char *) * argc);

	for (int i = argc - 1; i >= 0; i--) {
		size_t len = strlen(argv[i]) + 1;

		sp = (char **)((char *)sp - len);
		memcpy(sp, argv[i], len);
		arg_ptrs[i] = (char *)sp;
	}

	char **env_ptrs = malloc(sizeof(char *) * envc);

	for (int i = envc - 1; i >= 0; i--) {
		size_t len = strlen(envp[i]) + 1;

		sp = (char **)((char *)sp - len);
		memcpy(sp, envp[i], len);
		env_ptrs[i] = (char *)sp;
	}

	sp = (char **)((unsigned long)sp & ~0xF);

	unsigned char random_bytes[16];
	int fd = open("/dev/urandom", O_RDONLY);

	read(fd, random_bytes, 16);
	close(fd);
	sp = (char **)((char *)sp - 16);
	memcpy(sp, random_bytes, 16);
	void *random_ptr = sp;

	uintptr_t phdr_addr = 0;

	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type == PT_LOAD &&
			ehdr->e_phoff >= phdr[i].p_offset &&
			ehdr->e_phoff < phdr[i].p_offset + phdr[i].p_filesz) {
			phdr_addr = phdr[i].p_vaddr + (ehdr->e_phoff - phdr[i].p_offset) + load_base;
			break;
		}
	}

	Elf64_auxv_t *auxv = (Elf64_auxv_t *)sp;

	auxv--;
	auxv->a_type = AT_NULL;
	auxv->a_un.a_val = 0;
	auxv--;
	auxv->a_type = AT_RANDOM;
	auxv->a_un.a_val = (uint64_t)random_ptr;
	auxv--;
	auxv->a_type = AT_EXECFN;
	auxv->a_un.a_val = (uint64_t)arg_ptrs[0];
	auxv--;
	auxv->a_type = AT_PHNUM;
	auxv->a_un.a_val = ehdr->e_phnum;
	auxv--;
	auxv->a_type = AT_PHENT;
	auxv->a_un.a_val = ehdr->e_phentsize;
	auxv--;
	auxv->a_type = AT_PHDR;
	auxv->a_un.a_val = phdr_addr;
	auxv--;
	auxv->a_type = AT_ENTRY;
	auxv->a_un.a_val = ehdr->e_entry + load_base;
	auxv--;
	auxv->a_type = AT_PAGESZ;
	auxv->a_un.a_val = page_size;

	if (ehdr->e_type == ET_DYN) {
		auxv--;
		auxv->a_type = AT_BASE;
		auxv->a_un.a_val = load_base;
	}

	sp = (char **)auxv;

	sp--;
	*sp = NULL;
	for (int i = envc - 1; i >= 0; i--) {
		sp--;
		*sp = env_ptrs[i];
	}

	sp--;
	*sp = NULL;
	for (int i = argc - 1; i >= 0; i--) {
		sp--;
		*sp = arg_ptrs[i];
	}

	sp--;
	*(long *)sp = argc;

	void (*entry)() = (void (*)())(ehdr->e_entry + load_base);
	// Transfer control
	__asm__ __volatile__(
		"mov %0, %%rsp\n"
		"xor %%rbp, %%rbp\n"
		"jmp *%1\n"
		:
		: "r"(sp), "r"(entry)
		: "memory");
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
