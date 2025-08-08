#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

// シンボルテーブルのデバッグ用簡易版
void debug_symbol_table(const char *filename) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        printf("ファイルを開けません: %s\n", filename);
        return;
    }
    
    // Mach-Oヘッダーを読み取り
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み込みに失敗\n");
        fclose(file);
        return;
    }
    
    if (header.magic != MH_MAGIC_64) {
        printf("64ビットMach-Oファイルではありません\n");
        fclose(file);
        return;
    }
    
    printf("=== デバッグ: Mach-Oヘッダー ===\n");
    printf("Magic: 0x%x\n", header.magic);
    printf("Commands: %d\n", header.ncmds);
    printf("Command size: %d\n", header.sizeofcmds);
    
    // ロードコマンドを検索してLC_SYMTABを見つける
    long cmd_offset = sizeof(struct mach_header_64);
    fseek(file, cmd_offset, SEEK_SET);
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        long lc_start = ftell(file);
        
        if (fread(&lc, sizeof(lc), 1, file) != 1) {
            printf("ロードコマンドの読み込みに失敗\n");
            break;
        }
        
        printf("\n=== コマンド %d ===\n", i + 1);
        printf("Type: 0x%x, Size: %d\n", lc.cmd, lc.cmdsize);
        
        if (lc.cmd == LC_SYMTAB) {
            printf("LC_SYMTAB発見!\n");
            
            // LC_SYMTABコマンドを読み取り
            fseek(file, lc_start, SEEK_SET);
            struct symtab_command symtab;
            if (fread(&symtab, sizeof(symtab), 1, file) == 1) {
                printf("シンボルテーブルオフセット: 0x%x\n", symtab.symoff);
                printf("シンボル数: %d\n", symtab.nsyms);
                printf("文字列テーブルオフセット: 0x%x\n", symtab.stroff);
                printf("文字列テーブルサイズ: %d\n", symtab.strsize);
                
                // 文字列テーブルを読み取り
                char *string_table = malloc(symtab.strsize);
                if (string_table) {
                    fseek(file, symtab.stroff, SEEK_SET);
                    if (fread(string_table, 1, symtab.strsize, file) == symtab.strsize) {
                        printf("\n=== 文字列テーブル内容 ===\n");
                        for (int j = 0; j < symtab.strsize; j++) {
                            if (string_table[j] == 0) {
                                printf("\\0");
                            } else if (string_table[j] >= 32 && string_table[j] <= 126) {
                                printf("%c", string_table[j]);
                            } else {
                                printf("\\x%02x", (unsigned char)string_table[j]);
                            }
                        }
                        printf("\n");
                        
                        // 文字列を抽出
                        printf("\n=== 文字列一覧 ===\n");
                        for (int j = 1; j < symtab.strsize; j++) {
                            if (string_table[j-1] == 0 && string_table[j] != 0) {
                                printf("オフセット %d: \"%s\"\n", j, &string_table[j]);
                            }
                        }
                    }
                    free(string_table);
                }
                
                // シンボルテーブルを読み取り
                struct nlist_64 *symbols = malloc(sizeof(struct nlist_64) * symtab.nsyms);
                if (symbols) {
                    fseek(file, symtab.symoff, SEEK_SET);
                    if (fread(symbols, sizeof(struct nlist_64), symtab.nsyms, file) == symtab.nsyms) {
                        printf("\n=== シンボルテーブル生データ ===\n");
                        for (int j = 0; j < (symtab.nsyms < 10 ? symtab.nsyms : 10); j++) {
                            printf("シンボル %d:\n", j);
                            printf("  n_strx: %d\n", symbols[j].n_un.n_strx);
                            printf("  n_type: 0x%02x\n", symbols[j].n_type);
                            printf("  n_sect: %d\n", symbols[j].n_sect);
                            printf("  n_desc: 0x%04x\n", symbols[j].n_desc);
                            printf("  n_value: 0x%016llx\n", symbols[j].n_value);
                        }
                    }
                    free(symbols);
                }
            }
            break;
        }
        
        // 次のロードコマンドへ
        fseek(file, lc_start + lc.cmdsize, SEEK_SET);
    }
    
    fclose(file);
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        printf("使用法: %s <Mach-Oファイル>\n", argv[0]);
        return 1;
    }
    
    debug_symbol_table(argv[1]);
    return 0;
}
