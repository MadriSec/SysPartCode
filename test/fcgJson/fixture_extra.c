typedef void (*callback)(void);

__attribute__((noinline, used)) static void target_a(void) { __asm__ volatile("" ::: "memory"); }

callback extra_target(void) {
    return target_a;
}
