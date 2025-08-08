#include <stdio.h>

// グローバル変数
int global_var = 42;
static int static_var = 10;

// 構造体定義
struct Point {
    int x;
    int y;
};

// 列挙型定義
enum Color {
    RED = 1,
    GREEN = 2,
    BLUE = 3
};

// 関数プロトタイプ
int add(int a, int b);
void print_point(struct Point *p);

// 関数定義
int add(int a, int b) {
    return a + b;
}

void print_point(struct Point *p) {
    printf("Point: (%d, %d)\n", p->x, p->y);
}

int main() {
    struct Point p = {1, 2};
    enum Color c = RED;
    int local_var = add(p.x, p.y);
    
    print_point(&p);
    printf("Sum: %d, Color: %d\n", local_var, c);
    
    return local_var;
}
