#include <stdio.h>

int global_var = 42;

int add(int a, int b) {
    return a + b;
}

int main() {
    int local_var = 10;
    int result = add(local_var, global_var);
    printf("Result: %d\n", result);
    return 0;
}
