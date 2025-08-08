int global_var = 42;
static int static_var = 10;

struct Point {
    int x;
    int y;
};

int add(int a, int b) {
    return a + b;
}

int main() {
    struct Point p = {1, 2};
    int local_var = add(p.x, p.y);
    return local_var;
}
