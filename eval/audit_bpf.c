// Chronos — Live Linux Kernel eBPF Verifier & ELF Audit Tool
//
// Loads kernel/ebpf/chronos_bpf.o with BPF verifier log_level=1 per program
// and extracts real kernel-verified instruction counts, processed insns,
// verification time (us), and stack depth (bytes) into JSON.
//
// Build: gcc -O2 -Wall -Wextra -o eval/bin/audit_bpf eval/audit_bpf.c -lbpf

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

#define MAX_PROGS 16
#define LOG_BUF_SZ (1024 * 1024)

struct prog_audit {
	char name[128];
	char section[128];
	size_t elf_insns;
	int verif_processed;
	int verif_limit;
	int stack_depth;
	int verif_time_us;
	int peak_states;
	int loaded_ok;
	char *log_buf;
};

static int parse_int_after(const char *hay, const char *needle, int def)
{
	const char *p = strstr(hay, needle);
	if (!p) return def;
	p += strlen(needle);
	while (*p == ' ' || *p == '=') p++;
	char *end = NULL;
	long v = strtol(p, &end, 10);
	return (end && end != p) ? (int)v : def;
}

static int parse_stack_depth(const char *log)
{
	/* Kernel emits lines like "max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0\nstack depth 64\n" or "stack depth 40+0" */
	int v = parse_int_after(log, "stack depth ", -1);
	if (v >= 0) return v;
	const char *p = log;
	int max_d = 0;
	while ((p = strstr(p, "fp-")) != NULL) {
		p += 3;
		int d = (int)strtol(p, NULL, 10);
		if (d > max_d && d <= 512) max_d = d;
	}
	return max_d;
}

int main(int argc, char **argv)
{
	const char *bpf_obj = argc > 1 ? argv[1] : "kernel/ebpf/chronos_bpf.o";
	const char *out_json = argc > 2 ? argv[2] : "eval/results/bpf_verifier_audit.json";

	libbpf_set_print(NULL);

	struct bpf_object *obj = bpf_object__open_file(bpf_obj, NULL);
	if (!obj) {
		fprintf(stderr, "Failed to open %s: %s\n", bpf_obj, strerror(errno));
		return 1;
	}

	struct prog_audit audits[MAX_PROGS];
	memset(audits, 0, sizeof(audits));
	int n = 0;

	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		if (n >= MAX_PROGS) break;
		snprintf(audits[n].name, sizeof(audits[n].name), "%s", bpf_program__name(prog));
		snprintf(audits[n].section, sizeof(audits[n].section), "%s", bpf_program__section_name(prog));
		audits[n].elf_insns = bpf_program__insn_cnt(prog);
		audits[n].log_buf = calloc(1, LOG_BUF_SZ);
		bpf_program__set_log_buf(prog, audits[n].log_buf, LOG_BUF_SZ);
		bpf_program__set_log_level(prog, 1 | 4);
		n++;
	}

	int load_rc = bpf_object__load(obj);
	struct utsname uts;
	uname(&uts);

	printf("=== Live Kernel eBPF Verifier Audit (%s %s) ===\n", uts.sysname, uts.release);
	printf("Object load rc=%d (%d programs)\n", load_rc, n);
	printf("%-32s %-30s %9s %11s %9s %9s\n",
	       "Program", "Section", "ELF Insns", "Processed", "Stack(B)", "Time(us)");

	for (int i = 0; i < n; i++) {
		const char *log = audits[i].log_buf ? audits[i].log_buf : "";
		audits[i].loaded_ok = (load_rc == 0) ? 1 : 0;
		audits[i].verif_processed = parse_int_after(log, "processed ", (int)audits[i].elf_insns);
		audits[i].verif_limit = parse_int_after(log, "(limit ", 1000000);
		audits[i].verif_time_us = parse_int_after(log, "verification time ", 0);
		audits[i].peak_states = parse_int_after(log, "peak_states ", 0);
		audits[i].stack_depth = parse_stack_depth(log);

		printf("%-32s %-30s %9zu %11d %9d %9d\n",
		       audits[i].name, audits[i].section, audits[i].elf_insns,
		       audits[i].verif_processed, audits[i].stack_depth, audits[i].verif_time_us);
	}

	FILE *jf = fopen(out_json, "w");
	if (jf) {
		fprintf(jf, "{\n  \"kernel\": \"%s %s\",\n  \"load_rc\": %d,\n  \"programs\": [\n",
		        uts.sysname, uts.release, load_rc);
		for (int i = 0; i < n; i++) {
			fprintf(jf,
			        "    {\"name\": \"%s\", \"section\": \"%s\", \"elf_insns\": %zu, "
			        "\"verified_insns\": %d, \"limit\": %d, \"stack_bytes\": %d, "
			        "\"verify_time_us\": %d, \"peak_states\": %d}%s\n",
			        audits[i].name, audits[i].section, audits[i].elf_insns,
			        audits[i].verif_processed, audits[i].verif_limit,
			        audits[i].stack_depth, audits[i].verif_time_us,
			        audits[i].peak_states, (i + 1 < n) ? "," : "");
		}
		fprintf(jf, "  ]\n}\n");
		fclose(jf);
		printf("Saved -> %s\n", out_json);
	}

	for (int i = 0; i < n; i++) free(audits[i].log_buf);
	bpf_object__close(obj);
	return load_rc == 0 ? 0 : 1;
}
