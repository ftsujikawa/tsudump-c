#include <stdio.h>

// 複数の構造体・関数・変数を含む複雑なテストケース
typedef struct {
    int x, y;
    char name[32];
} Point;

typedef enum {
    RED = 1,
    GREEN = 2,
    BLUE = 3
} Color;

int global_var = 42;
static int static_var = 100;
Point global_point = {10, 20, "origin"};

void simple_function(int param) {
    int local_var = param * 2;
    printf("Local: %d\n", local_var);
}

int complex_function(Point *p, Color c) {
    static int call_count = 0;
    call_count++;
    
    switch(c) {
        case RED:
            p->x += 1;
            break;
        case GREEN:
            p->y += 1;
            break;
        case BLUE:
            p->x += p->y;
            break;
    }
    
    return call_count;
}

int main() {
    Point local_point = {5, 15, "local"};
    Color color = RED;
    
    simple_function(global_var);
    int result = complex_function(&local_point, color);
    
    printf("Result: %d, Point: (%d, %d, %s)\n", 
           result, local_point.x, local_point.y, local_point.name);
    
    return 0;
}
