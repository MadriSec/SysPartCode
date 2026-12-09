typedef void (*callback)(void);
callback extra_target(void);

__attribute__((noinline, used)) static void target_a(void) { __asm__ volatile("" ::: "memory"); }
__attribute__((noinline, used)) void target_b(void) { __asm__ volatile("" ::: "memory"); }

__attribute__((used)) callback candidates[] = {target_a, target_b};

int main(int argc, char **argv) {
    (void)argv;
    callback volatile selected = candidates[argc & 1];
    selected();
    selected();
    callback other = extra_target();
    other();
    return 0;
}
