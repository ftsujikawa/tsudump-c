#include <stdio.h>

int global_var = 42;

struct Point {
    int x;
    int y;
};

int add(int a, int b) {
    return a + b;
}

int main() {
    int local_var = 10;
    char *str = "hello world";
    struct Point p = {1, 2};
    
    int result = add(local_var, global_var);
    printf("Result: %d\n", result);
    
    return 0;
}
