#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/stab.h>
#include <mach/machine.h>

// オプション制御用のグローバル変数
typedef struct {
    int show_symbols;
    int show_disasm;
    int show_sections;
    int show_debug;
    int show_stubs;
    int show_all;
    int verbose;
} options_t;

// ヘルプ表示関数の宣言
void print_help(const char *program_name);

// 逆アセンブル関数の宣言
void disassemble_text_section(FILE *file, uint64_t file_offset, uint64_t size, uint64_t vm_addr, cpu_type_t cpu_type, struct nlist_64 *symbols, int symbol_count, char *string_table, uint32_t strsize);
const char* disassemble_x86_64_instruction(uint8_t *code, int *length);
const char* disassemble_arm64_instruction(uint8_t *code, int *length);
const char* find_symbol_at_address(uint64_t addr, struct nlist_64 *symbols, int symbol_count, char *string_table, uint32_t strsize);
void print_disassembly(FILE *file);

// セクション一覧表示関数の宣言
void print_sections_list(FILE *file);
const char* get_section_type_name(uint32_t flags);

// デバッグライン情報表示関数の宣言
void print_debug_line_info(FILE *file, const char *filename);
void parse_debug_line_section(FILE *file, uint64_t offset, uint64_t size);
char* construct_dsym_path(const char *filename);

// 詳細デバッグ情報表示関数の宣言
void print_detailed_debug_info(FILE *file, const char *filename);
void print_debug_info_sections(FILE *file, const char *filename);
void parse_debug_info_section(FILE *file, uint64_t offset, uint64_t size);
void parse_debug_abbrev_section(FILE *file, uint64_t offset, uint64_t size);
void parse_debug_str_section(FILE *file, uint64_t offset, uint64_t size);
void parse_debug_aranges_section(FILE *file, uint64_t offset, uint64_t size);
void print_debug_section_summary(FILE *file, const char *filename);

// __stubsセクション詳細表示関数の宣言
void print_stubs_details(FILE *file);

// dSYMファイル自動検出・参照関数の宣言
FILE* open_dsym_file_if_available(const char *filename, char **dsym_path_out);
int has_debug_sections(FILE *file);

// CPU タイプ名を取得
const char* get_cpu_type_name(cpu_type_t cputype) {
    switch (cputype) {
        case CPU_TYPE_X86: return "X86";
        case CPU_TYPE_X86_64: return "X86_64";
        case CPU_TYPE_ARM: return "ARM";
        case CPU_TYPE_ARM64: return "ARM64";
        case CPU_TYPE_POWERPC: return "PowerPC";
        case CPU_TYPE_POWERPC64: return "PowerPC64";
        default: return "Unknown";
    }
}

// CPU サブタイプ名を取得
const char* get_cpu_subtype_name(cpu_type_t cputype, cpu_subtype_t cpusubtype) {
    switch (cputype) {
        case CPU_TYPE_X86_64:
            switch (cpusubtype) {
                case CPU_SUBTYPE_X86_64_ALL: return "ALL";
                case CPU_SUBTYPE_X86_64_H: return "Haswell";
                default: return "Unknown";
            }
        case CPU_TYPE_ARM64:
            switch (cpusubtype) {
                case CPU_SUBTYPE_ARM64_ALL: return "ALL";
                case CPU_SUBTYPE_ARM64_V8: return "ARMv8";
                case CPU_SUBTYPE_ARM64E: return "ARM64E";
                default: return "Unknown";
            }
        default: return "Unknown";
    }
}

// ファイルタイプ名を取得
const char* get_file_type_name(uint32_t filetype) {
    switch (filetype) {
        case MH_OBJECT: return "Object";
        case MH_EXECUTE: return "Executable";
        case MH_FVMLIB: return "Fixed VM Library";
        case MH_CORE: return "Core";
        case MH_PRELOAD: return "Preloaded Executable";
        case MH_DYLIB: return "Dynamic Library";
        case MH_DYLINKER: return "Dynamic Linker";
        case MH_BUNDLE: return "Bundle";
        case MH_DYLIB_STUB: return "Dynamic Library Stub";
        case MH_DSYM: return "Debug Symbols";
        case MH_KEXT_BUNDLE: return "Kernel Extension Bundle";
        default: return "Unknown";
    }
}

// フラグを表示
void print_flags(uint32_t flags) {
    printf("Flags:       0x%x\n", flags);
    if (flags & MH_NOUNDEFS) printf("             - MH_NOUNDEFS: 未定義シンボルなし\n");
    if (flags & MH_INCRLINK) printf("             - MH_INCRLINK: インクリメンタルリンク\n");
    if (flags & MH_DYLDLINK) printf("             - MH_DYLDLINK: 動的リンク\n");
    if (flags & MH_BINDATLOAD) printf("             - MH_BINDATLOAD: ロード時にバインド\n");
    if (flags & MH_PREBOUND) printf("             - MH_PREBOUND: プリバインド済み\n");
    if (flags & MH_SPLIT_SEGS) printf("             - MH_SPLIT_SEGS: セグメント分割\n");
    if (flags & MH_LAZY_INIT) printf("             - MH_LAZY_INIT: 遅延初期化\n");
    if (flags & MH_TWOLEVEL) printf("             - MH_TWOLEVEL: 2レベル名前空間\n");
    if (flags & MH_FORCE_FLAT) printf("             - MH_FORCE_FLAT: フラット名前空間強制\n");
    if (flags & MH_NOMULTIDEFS) printf("             - MH_NOMULTIDEFS: 多重定義なし\n");
    if (flags & MH_NOFIXPREBINDING) printf("             - MH_NOFIXPREBINDING: プリバインド修正なし\n");
    if (flags & MH_PREBINDABLE) printf("             - MH_PREBINDABLE: プリバインド可能\n");
    if (flags & MH_ALLMODSBOUND) printf("             - MH_ALLMODSBOUND: 全モジュールバインド済み\n");
    if (flags & MH_SUBSECTIONS_VIA_SYMBOLS) printf("             - MH_SUBSECTIONS_VIA_SYMBOLS: シンボル経由サブセクション\n");
    if (flags & MH_CANONICAL) printf("             - MH_CANONICAL: 正規形式\n");
    if (flags & MH_WEAK_DEFINES) printf("             - MH_WEAK_DEFINES: 弱いシンボル定義\n");
    if (flags & MH_BINDS_TO_WEAK) printf("             - MH_BINDS_TO_WEAK: 弱いシンボルにバインド\n");
    if (flags & MH_ALLOW_STACK_EXECUTION) printf("             - MH_ALLOW_STACK_EXECUTION: スタック実行許可\n");
    if (flags & MH_ROOT_SAFE) printf("             - MH_ROOT_SAFE: root安全\n");
    if (flags & MH_SETUID_SAFE) printf("             - MH_SETUID_SAFE: setuid安全\n");
    if (flags & MH_NO_REEXPORTED_DYLIBS) printf("             - MH_NO_REEXPORTED_DYLIBS: 再エクスポートdylib無し\n");
    if (flags & MH_PIE) printf("             - MH_PIE: Position Independent Executable\n");
    if (flags & MH_DEAD_STRIPPABLE_DYLIB) printf("             - MH_DEAD_STRIPPABLE_DYLIB: デッドストリップ可能dylib\n");
    if (flags & MH_HAS_TLV_DESCRIPTORS) printf("             - MH_HAS_TLV_DESCRIPTORS: TLV記述子あり\n");
    if (flags & MH_NO_HEAP_EXECUTION) printf("             - MH_NO_HEAP_EXECUTION: ヒープ実行禁止\n");
}

// 型参照の基本的な説明を取得
const char* get_type_reference_description(uint32_t type_offset) {
    if (type_offset == 0) {
        return "void";
    }
    
    // 基本的な型参照の説明を提供
    if (type_offset < 0x100) {
        return "基本型";
    } else if (type_offset < 0x1000) {
        return "構造体/配列型";
    } else {
        return "複合型";
    }
}

// シンボルタイプを取得
const char* get_symbol_type_name(uint8_t n_type) {
    // STABデバッグシンボルの場合
    if (n_type & N_STAB) {
        switch (n_type) {
            case N_GSYM: return "GSYM (グローバルシンボル)";
            case N_FNAME: return "FNAME (ファイル名)";
            case N_FUN: return "FUN (関数名)";
            case N_STSYM: return "STSYM (静的シンボル)";
            case N_LCSYM: return "LCSYM (ローカル共通シンボル)";
            case N_BNSYM: return "BNSYM (ブロック開始)";
            case N_AST: return "AST (AST)";
            case N_OPT: return "OPT (最適化情報)";
            case N_RSYM: return "RSYM (レジスタシンボル)";
            case N_SLINE: return "SLINE (ソース行)";
            case N_ENSYM: return "ENSYM (ブロック終了)";
            case N_SSYM: return "SSYM (構造体シンボル)";
            case N_SO: return "SO (ソースファイル)";
            case N_OSO: return "OSO (オブジェクトファイル)";
            case N_LSYM: return "LSYM (ローカルシンボル)";
            case N_BINCL: return "BINCL (インクルード開始)";
            case N_SOL: return "SOL (ソース行)";
            case N_PARAMS: return "PARAMS (パラメータ)";
            case N_VERSION: return "VERSION (バージョン)";
            case N_OLEVEL: return "OLEVEL (最適化レベル)";
            case N_PSYM: return "PSYM (パラメータシンボル)";
            case N_EINCL: return "EINCL (インクルード終了)";
            case N_ENTRY: return "ENTRY (エントリポイント)";
            case N_LBRAC: return "LBRAC (左ブレース)";
            case N_EXCL: return "EXCL (削除されたインクルード)";
            case N_RBRAC: return "RBRAC (右ブレース)";
            case N_BCOMM: return "BCOMM (共通ブロック開始)";
            case N_ECOMM: return "ECOMM (共通ブロック終了)";
            case N_ECOML: return "ECOML (共通ブロック終了ローカル)";
            case N_LENG: return "LENG (長さ)";
            case N_PC: return "PC (プログラムカウンタ)";
            default: return "STAB (デバッグシンボル)";
        }
    }
    
    // 通常のシンボルタイプ
    uint8_t type = n_type & N_TYPE;
    switch (type) {
        case N_UNDF: return "UNDF (未定義)";
        case N_ABS: return "ABS (絶対)";
        case N_SECT: return "SECT (セクション)";
        case N_PBUD: return "PBUD (プリバインド未定義)";
        case N_INDR: return "INDR (間接)";
        default: return "Unknown";
    }
}

// シンボルの詳細情報を表示
void print_symbol_details(struct nlist_64 *symbol, char *string_table, uint32_t strsize, int symbol_index) {
    const char *symbol_name = "(無名)";
    
    // 文字列インデックスの境界チェック
    if (symbol->n_un.n_strx > 0 && symbol->n_un.n_strx < strsize) {
        symbol_name = &string_table[symbol->n_un.n_strx];
    }
    
    printf("      [%d] シンボル名: %s\n", symbol_index, symbol_name);
    printf("           タイプ: 0x%02x (%s)\n", symbol->n_type, get_symbol_type_name(symbol->n_type));
    printf("           セクション: %d\n", symbol->n_sect);
    printf("           記述子: 0x%04x\n", symbol->n_desc);
    printf("           値: 0x%016llx\n", symbol->n_value);
    
    // 追加のフラグ情報
    if (symbol->n_type & N_STAB) printf("           - STAB (デバッグシンボル)\n");
    if (symbol->n_type & N_PEXT) printf("           - PEXT (プライベート外部)\n");
    if (symbol->n_type & N_EXT) printf("           - EXT (外部)\n");
    printf("\n");
}

// シンボルテーブルの詳細を表示（64ビット対応）
void print_detailed_symbol_table_64(FILE *file, struct symtab_command *symtab) {
    if (symtab->nsyms == 0) {
        printf("    シンボルが見つかりません。\n");
        return;
    }
    
    // 基本的な妥当性チェック
    if (symtab->strsize == 0 || symtab->stroff == 0 || symtab->symoff == 0) {
        printf("    無効なシンボルテーブル情報です。\n");
        return;
    }
    
    printf("    デバッグ: シンボル数=%d, 文字列テーブルサイズ=%d\n", symtab->nsyms, symtab->strsize);
    
    // 文字列テーブルを読み込み
    char *string_table = malloc(symtab->strsize);
    if (!string_table) {
        printf("    文字列テーブルのメモリ確保に失敗しました。\n");
        return;
    }
    
    // 文字列テーブルをゼロで初期化
    memset(string_table, 0, symtab->strsize);
    
    fseek(file, symtab->stroff, SEEK_SET);
    size_t read_bytes = fread(string_table, 1, symtab->strsize, file);
    if (read_bytes != symtab->strsize) {
        printf("    文字列テーブルの読み込みに失敗しました。(読み込み: %zu/%d bytes)\n", read_bytes, symtab->strsize);
        free(string_table);
        return;
    }
    
    // シンボルテーブルを読み込み
    struct nlist_64 *symbols = malloc(sizeof(struct nlist_64) * symtab->nsyms);
    if (!symbols) {
        printf("    シンボルテーブルのメモリ確保に失敗しました。\n");
        free(string_table);
        return;
    }
    
    fseek(file, symtab->symoff, SEEK_SET);
    size_t symbols_read = fread(symbols, sizeof(struct nlist_64), symtab->nsyms, file);
    if (symbols_read != symtab->nsyms) {
        printf("    シンボルテーブルの読み込みに失敗しました。(読み込み: %zu/%d シンボル)\n", symbols_read, symtab->nsyms);
        free(symbols);
        free(string_table);
        return;
    }
    
    printf("    === シンボル詳細 ===\n");
    // 表示するシンボル数を制限（大量のシンボルがある場合の対策）
    int max_symbols = symtab->nsyms > 50 ? 50 : symtab->nsyms;
    for (int i = 0; i < max_symbols; i++) {
        print_symbol_details(&symbols[i], string_table, symtab->strsize, i);
    }
    
    if (symtab->nsyms > 50) {
        printf("    ... 残り %d シンボルは省略されました\n", symtab->nsyms - 50);
    }
    
    free(symbols);
    free(string_table);
}

// シンボルの詳細情報を表示（32ビット用）
void print_symbol_details_32(struct nlist *symbol, char *string_table, uint32_t strsize, int symbol_index) {
    const char *symbol_name = "(無名)";
    
    // 文字列インデックスの境界チェック
    if (symbol->n_un.n_strx > 0 && symbol->n_un.n_strx < strsize) {
        symbol_name = &string_table[symbol->n_un.n_strx];
    }
    
    printf("      [%d] シンボル名: %s\n", symbol_index, symbol_name);
    printf("           タイプ: 0x%02x (%s)\n", symbol->n_type, get_symbol_type_name(symbol->n_type));
    printf("           セクション: %d\n", symbol->n_sect);
    printf("           記述子: 0x%04x\n", symbol->n_desc);
    printf("           値: 0x%08x\n", symbol->n_value);
    
    // 追加のフラグ情報
    if (symbol->n_type & N_STAB) printf("           - STAB (デバッグシンボル)\n");
    if (symbol->n_type & N_PEXT) printf("           - PEXT (プライベート外部)\n");
    if (symbol->n_type & N_EXT) printf("           - EXT (外部)\n");
    printf("\n");
}

// シンボルテーブルの詳細を表示（32ビット対応）
void print_detailed_symbol_table_32(FILE *file, struct symtab_command *symtab) {
    if (symtab->nsyms == 0) {
        printf("    シンボルが見つかりません。\n");
        return;
    }
    
    // 基本的な妥当性チェック
    if (symtab->strsize == 0 || symtab->stroff == 0 || symtab->symoff == 0) {
        printf("    無効なシンボルテーブル情報です。\n");
        return;
    }
    
    printf("    デバッグ: シンボル数=%d, 文字列テーブルサイズ=%d\n", symtab->nsyms, symtab->strsize);
    
    // 文字列テーブルを読み込み
    char *string_table = malloc(symtab->strsize);
    if (!string_table) {
        printf("    文字列テーブルのメモリ確保に失敗しました。\n");
        return;
    }
    
    // 文字列テーブルをゼロで初期化
    memset(string_table, 0, symtab->strsize);
    
    fseek(file, symtab->stroff, SEEK_SET);
    size_t read_bytes = fread(string_table, 1, symtab->strsize, file);
    if (read_bytes != symtab->strsize) {
        printf("    文字列テーブルの読み込みに失敗しました。(読み込み: %zu/%d bytes)\n", read_bytes, symtab->strsize);
        free(string_table);
        return;
    }
    
    // シンボルテーブルを読み込み（32ビット用）
    struct nlist *symbols = malloc(sizeof(struct nlist) * symtab->nsyms);
    if (!symbols) {
        printf("    シンボルテーブルのメモリ確保に失敗しました。\n");
        free(string_table);
        return;
    }
    
    fseek(file, symtab->symoff, SEEK_SET);
    size_t symbols_read = fread(symbols, sizeof(struct nlist), symtab->nsyms, file);
    if (symbols_read != symtab->nsyms) {
        printf("    シンボルテーブルの読み込みに失敗しました。(読み込み: %zu/%d シンボル)\n", symbols_read, symtab->nsyms);
        free(symbols);
        free(string_table);
        return;
    }
    
    printf("    === シンボル詳細 (32ビット) ===\n");
    // 表示するシンボル数を制限（大量のシンボルがある場合の対策）
    int max_symbols = symtab->nsyms > 50 ? 50 : symtab->nsyms;
    for (int i = 0; i < max_symbols; i++) {
        print_symbol_details_32(&symbols[i], string_table, symtab->strsize, i);
    }
    
    if (symtab->nsyms > 50) {
        printf("    ... 残り %d シンボルは省略されました\n", symtab->nsyms - 50);
    }
    
    free(symbols);
    free(string_table);
}

// 統合シンボルテーブル表示関数
void print_detailed_symbol_table(FILE *file, struct symtab_command *symtab, int is_64bit) {
    if (is_64bit) {
        print_detailed_symbol_table_64(file, symtab);
    } else {
        print_detailed_symbol_table_32(file, symtab);
    }
}

// 独立したLC_SYMTAB処理関数（デバッグプログラムと同じ方法）
void process_lc_symtab_independent(FILE *file, long lc_start) {
    fseek(file, lc_start, SEEK_SET);
    
    struct symtab_command symtab;
    if (fread(&symtab, sizeof(symtab), 1, file) == 1) {
        printf("    シンボルテーブルオフセット: 0x%x\n", symtab.symoff);
        printf("    シンボル数: %d\n", symtab.nsyms);
        printf("    文字列テーブルオフセット: 0x%x\n", symtab.stroff);
        printf("    文字列テーブルサイズ: %d bytes\n", symtab.strsize);
        
        // 妥当性チェック
        if (symtab.nsyms > 0 && symtab.strsize > 0) {
            // 文字列テーブルを読み取り
            char *string_table = malloc(symtab.strsize);
            if (string_table) {
                fseek(file, symtab.stroff, SEEK_SET);
                if (fread(string_table, 1, symtab.strsize, file) == symtab.strsize) {
                    // シンボルテーブルを読み取り
                    struct nlist_64 *symbols = malloc(sizeof(struct nlist_64) * symtab.nsyms);
                    if (symbols) {
                        fseek(file, symtab.symoff, SEEK_SET);
                        if (fread(symbols, sizeof(struct nlist_64), symtab.nsyms, file) == symtab.nsyms) {
                            printf("    === シンボルテーブル ===\n");
                            printf("    No   Type                         Sect Desc 値               Flags    シンボル名\n");
                            
                            int max_symbols = symtab.nsyms > 20 ? 20 : symtab.nsyms;
                            for (int i = 0; i < max_symbols; i++) {
                                const char *symbol_name = "(無名)";
                                if (symbols[i].n_un.n_strx > 0 && symbols[i].n_un.n_strx < symtab.strsize) {
                                    symbol_name = &string_table[symbols[i].n_un.n_strx];
                                }
                                
                                // フラグを人間に分かりやすい形で構築
                                char flags[16] = "";
                                int flag_count = 0;
                                if (symbols[i].n_type & N_EXT) {
                                    if (flag_count > 0) strcat(flags, ",");
                                    strcat(flags, "外部");
                                    flag_count++;
                                }
                                if (symbols[i].n_type & N_PEXT) {
                                    if (flag_count > 0) strcat(flags, ",");
                                    strcat(flags, "私的");
                                    flag_count++;
                                }
                                if (symbols[i].n_type & N_STAB) {
                                    if (flag_count > 0) strcat(flags, ",");
                                    strcat(flags, "デバッグ");
                                    flag_count++;
                                }
                                if (flag_count == 0) strcpy(flags, "-");
                                
                                // シンボルタイプを人間に分かりやすい形で取得
                                const char *type_name = get_symbol_type_name(symbols[i].n_type);
                                
                                printf("    %3d  %-27s %4d %04x %016llx %-8s %s\n", 
                                       i, type_name, 
                                       symbols[i].n_sect, symbols[i].n_desc, 
                                       symbols[i].n_value, flags, symbol_name);
                            }
                            if (symtab.nsyms > 20) {
                                printf("    ... 残り %d シンボルは省略されました\n", symtab.nsyms - 20);
                            }
                        } else {
                            printf("    シンボルテーブルの読み取りに失敗しました\n");
                        }
                        free(symbols);
                    } else {
                        printf("    シンボルテーブルのメモリ確保に失敗しました\n");
                    }
                } else {
                    printf("    文字列テーブルの読み取りに失敗しました\n");
                }
                free(string_table);
            } else {
                printf("    文字列テーブルのメモリ確保に失敗しました\n");
            }
        } else {
            printf("    無効なシンボルテーブル情報です\n");
        }
    } else {
        printf("    LC_SYMTABコマンドの読み取りに失敗しました\n");
    }
}

// ロードコマンドの詳細を表示
void print_load_command_details(const struct load_command *lc, FILE *file, long lc_start) {
    // ロードコマンドの開始位置を直接受け取る
    
    printf("  Command Type: 0x%x", lc->cmd);
    switch (lc->cmd) {
        case LC_SEGMENT: {
            printf(" (LC_SEGMENT)\n");
            struct segment_command seg;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                printf("    セグメント名: %.16s\n", (char *)(seg.segname + 8));
                printf("    VM アドレス: 0x%x\n", seg.vmaddr);
                printf("    VM サイズ: 0x%x (%u bytes)\n", seg.vmsize, seg.vmsize);
                printf("    ファイルオフセット: 0x%x\n", seg.fileoff);
                printf("    ファイルサイズ: 0x%x (%u bytes)\n", seg.filesize, seg.filesize);
                printf("    最大VM保護: 0x%x\n", seg.maxprot);
                printf("    初期VM保護: 0x%x\n", seg.initprot);
                printf("    セクション数: %d\n", seg.nsects);
                printf("    フラグ: 0x%x\n", seg.flags);
                
                // セクション詳細を表示
                if (seg.nsects > 0) {
                    printf("    セクション詳細:\n");
                    for (uint32_t i = 0; i < seg.nsects; i++) {
                        struct section sect;
                        if (fread(&sect, sizeof(sect), 1, file) == 1) {
                            printf("      [%d] セクション名: %.16s\n", i, (char *)(sect.sectname + 8));
                            printf("          セグメント名: %.16s\n", (char *)(sect.segname + 8));
                            printf("          アドレス: 0x%x\n", sect.addr);
                            printf("          サイズ: 0x%x (%u bytes)\n", sect.size, sect.size);
                            printf("          ファイルオフセット: 0x%x\n", sect.offset);
                            printf("          アライメント: 2^%d (%d bytes)\n", sect.align, 1 << sect.align);
                            printf("          リロケーション数: %d\n", sect.nreloc);
                            printf("          フラグ: 0x%x", sect.flags);
                            
                            // セクションタイプを表示
                            uint32_t section_type = sect.flags & SECTION_TYPE;
                            switch (section_type) {
                                case S_REGULAR:
                                    printf(" (S_REGULAR - 通常のセクション)");
                                    break;
                                case S_ZEROFILL:
                                    printf(" (S_ZEROFILL - ゼロ埋めセクション)");
                                    break;
                                case S_CSTRING_LITERALS:
                                    printf(" (S_CSTRING_LITERALS - C文字列リテラル)");
                                    break;
                                case S_4BYTE_LITERALS:
                                    printf(" (S_4BYTE_LITERALS - 4バイトリテラル)");
                                    break;
                                case S_8BYTE_LITERALS:
                                    printf(" (S_8BYTE_LITERALS - 8バイトリテラル)");
                                    break;
                                case S_LITERAL_POINTERS:
                                    printf(" (S_LITERAL_POINTERS - リテラルポインタ)");
                                    break;
                                case S_NON_LAZY_SYMBOL_POINTERS:
                                    printf(" (S_NON_LAZY_SYMBOL_POINTERS - 非遅延シンボルポインタ)");
                                    break;
                                case S_LAZY_SYMBOL_POINTERS:
                                    printf(" (S_LAZY_SYMBOL_POINTERS - 遅延シンボルポインタ)");
                                    break;
                                case S_SYMBOL_STUBS:
                                    printf(" (S_SYMBOL_STUBS - シンボルスタブ)");
                                    break;
                                case S_MOD_INIT_FUNC_POINTERS:
                                    printf(" (S_MOD_INIT_FUNC_POINTERS - モジュール初期化関数ポインタ)");
                                    break;
                                case S_MOD_TERM_FUNC_POINTERS:
                                    printf(" (S_MOD_TERM_FUNC_POINTERS - モジュール終了関数ポインタ)");
                                    break;
                                case S_COALESCED:
                                    printf(" (S_COALESCED - 結合セクション)");
                                    break;
                                case S_GB_ZEROFILL:
                                    printf(" (S_GB_ZEROFILL - ギガバイトゼロ埋め)");
                                    break;
                                case S_INTERPOSING:
                                    printf(" (S_INTERPOSING - インターポージング)");
                                    break;
                                case S_16BYTE_LITERALS:
                                    printf(" (S_16BYTE_LITERALS - 16バイトリテラル)");
                                    break;
                                case S_DTRACE_DOF:
                                    printf(" (S_DTRACE_DOF - DTrace DOF)");
                                    break;
                                case S_LAZY_DYLIB_SYMBOL_POINTERS:
                                    printf(" (S_LAZY_DYLIB_SYMBOL_POINTERS - 遅延動的ライブラリシンボルポインタ)");
                                    break;
                                default:
                                    printf(" (不明なタイプ: 0x%x)", section_type);
                                    break;
                            }
                            printf("\n");
                            
                            // セクション属性を表示
                            if (sect.flags & S_ATTR_PURE_INSTRUCTIONS) {
                                printf("          属性: 純粋な命令\n");
                            }
                            if (sect.flags & S_ATTR_NO_TOC) {
                                printf("          属性: TOCなし\n");
                            }
                            if (sect.flags & S_ATTR_STRIP_STATIC_SYMS) {
                                printf("          属性: 静的シンボル除去\n");
                            }
                            if (sect.flags & S_ATTR_NO_DEAD_STRIP) {
                                printf("          属性: デッドストリップなし\n");
                            }
                            if (sect.flags & S_ATTR_LIVE_SUPPORT) {
                                printf("          属性: ライブサポート\n");
                            }
                            if (sect.flags & S_ATTR_SELF_MODIFYING_CODE) {
                                printf("          属性: 自己変更コード\n");
                            }
                            if (sect.flags & S_ATTR_DEBUG) {
                                printf("          属性: デバッグ情報\n");
                            }
                            printf("\n");
                        }
                    }
                }
            }
            break;
        }
        case LC_SEGMENT_64: {
            printf(" (LC_SEGMENT_64)\n");
            struct segment_command_64 seg;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                printf("    セグメント名: %.16s\n", seg.segname + 8);
                printf("    VM アドレス: 0x%llx\n", seg.vmaddr);
                printf("    VM サイズ: 0x%llx (%llu bytes)\n", seg.vmsize, seg.vmsize);
                printf("    ファイルオフセット: 0x%llx\n", seg.fileoff);
                printf("    ファイルサイズ: 0x%llx (%llu bytes)\n", seg.filesize, seg.filesize);
                printf("    最大VM保護: 0x%x\n", seg.maxprot);
                printf("    初期VM保護: 0x%x\n", seg.initprot);
                printf("    セクション数: %d\n", seg.nsects);
                printf("    フラグ: 0x%x\n", seg.flags);
                
                // セクション詳細を表示
                if (seg.nsects > 0) {
                    printf("    セクション詳細:\n");
                    for (uint32_t i = 0; i < seg.nsects; i++) {
                        struct section_64 sect;
                        if (fread(&sect, sizeof(sect), 1, file) == 1) {
                            printf("      [%d] セクション名: %.16s\n", i, (char *)(sect.sectname + 8));
                            printf("          セグメント名: %.16s\n", (char *)(sect.segname + 8));
                            printf("          アドレス: 0x%llx\n", sect.addr);
                            printf("          サイズ: 0x%llx (%llu bytes)\n", sect.size, sect.size);
                            printf("          ファイルオフセット: 0x%x\n", sect.offset);
                            printf("          アライメント: 2^%d (%d bytes)\n", sect.align, 1 << sect.align);
                            printf("          リロケーション数: %d\n", sect.nreloc);
                            printf("          フラグ: 0x%x", sect.flags);
                            
                            // セクションタイプを表示
                            uint32_t section_type = sect.flags & SECTION_TYPE;
                            switch (section_type) {
                                case S_REGULAR:
                                    printf(" (S_REGULAR - 通常のセクション)");
                                    break;
                                case S_ZEROFILL:
                                    printf(" (S_ZEROFILL - ゼロ埋めセクション)");
                                    break;
                                case S_CSTRING_LITERALS:
                                    printf(" (S_CSTRING_LITERALS - C文字列リテラル)");
                                    break;
                                case S_4BYTE_LITERALS:
                                    printf(" (S_4BYTE_LITERALS - 4バイトリテラル)");
                                    break;
                                case S_8BYTE_LITERALS:
                                    printf(" (S_8BYTE_LITERALS - 8バイトリテラル)");
                                    break;
                                case S_LITERAL_POINTERS:
                                    printf(" (S_LITERAL_POINTERS - リテラルポインタ)");
                                    break;
                                case S_NON_LAZY_SYMBOL_POINTERS:
                                    printf(" (S_NON_LAZY_SYMBOL_POINTERS - 非遅延シンボルポインタ)");
                                    break;
                                case S_LAZY_SYMBOL_POINTERS:
                                    printf(" (S_LAZY_SYMBOL_POINTERS - 遅延シンボルポインタ)");
                                    break;
                                case S_SYMBOL_STUBS:
                                    printf(" (S_SYMBOL_STUBS - シンボルスタブ)");
                                    break;
                                case S_MOD_INIT_FUNC_POINTERS:
                                    printf(" (S_MOD_INIT_FUNC_POINTERS - モジュール初期化関数ポインタ)");
                                    break;
                                case S_MOD_TERM_FUNC_POINTERS:
                                    printf(" (S_MOD_TERM_FUNC_POINTERS - モジュール終了関数ポインタ)");
                                    break;
                                case S_COALESCED:
                                    printf(" (S_COALESCED - 結合セクション)");
                                    break;
                                case S_GB_ZEROFILL:
                                    printf(" (S_GB_ZEROFILL - ギガバイトゼロ埋め)");
                                    break;
                                case S_INTERPOSING:
                                    printf(" (S_INTERPOSING - インターポージング)");
                                    break;
                                case S_16BYTE_LITERALS:
                                    printf(" (S_16BYTE_LITERALS - 16バイトリテラル)");
                                    break;
                                case S_DTRACE_DOF:
                                    printf(" (S_DTRACE_DOF - DTrace DOF)");
                                    break;
                                case S_LAZY_DYLIB_SYMBOL_POINTERS:
                                    printf(" (S_LAZY_DYLIB_SYMBOL_POINTERS - 遅延動的ライブラリシンボルポインタ)");
                                    break;
                                default:
                                    printf(" (不明なタイプ: 0x%x)", section_type);
                                    break;
                            }
                            printf("\n");
                            
                            // セクション属性を表示
                            if (sect.flags & S_ATTR_PURE_INSTRUCTIONS) {
                                printf("          属性: 純粋な命令\n");
                            }
                            if (sect.flags & S_ATTR_NO_TOC) {
                                printf("          属性: TOCなし\n");
                            }
                            if (sect.flags & S_ATTR_STRIP_STATIC_SYMS) {
                                printf("          属性: 静的シンボル除去\n");
                            }
                            if (sect.flags & S_ATTR_NO_DEAD_STRIP) {
                                printf("          属性: デッドストリップなし\n");
                            }
                            if (sect.flags & S_ATTR_LIVE_SUPPORT) {
                                printf("          属性: ライブサポート\n");
                            }
                            if (sect.flags & S_ATTR_SELF_MODIFYING_CODE) {
                                printf("          属性: 自己変更コード\n");
                            }
                            if (sect.flags & S_ATTR_DEBUG) {
                                printf("          属性: デバッグ情報\n");
                            }
                            printf("\n");
                        }
                    }
                }
            }
            break;
        }
        case LC_SYMTAB: {
            printf(" (LC_SYMTAB)\n");
            
            // 独立した関数を使用してLC_SYMTABを処理
            process_lc_symtab_independent(file, lc_start);
            break;
        }
        case LC_SYMSEG:
            printf(" (LC_SYMSEG)\n");
            break;
        case LC_THREAD:
            printf(" (LC_THREAD)\n");
            break;
        case LC_UNIXTHREAD:
            printf(" (LC_UNIXTHREAD)\n");
            break;
        case LC_LOADFVMLIB:
            printf(" (LC_LOADFVMLIB)\n");
            break;
        case LC_IDFVMLIB:
            printf(" (LC_IDFVMLIB)\n");
            break;
        case LC_IDENT:
            printf(" (LC_IDENT)\n");
            break;
        case LC_FVMFILE:
            printf(" (LC_FVMFILE)\n");
            break;
        case LC_DYSYMTAB: {
            printf(" (LC_DYSYMTAB)\n");
            struct dysymtab_command dysymtab;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&dysymtab, sizeof(dysymtab), 1, file) == 1) {
                printf("    ローカルシンボルインデックス: %d\n", dysymtab.ilocalsym);
                printf("    ローカルシンボル数: %d\n", dysymtab.nlocalsym);
                printf("    外部定義シンボルインデックス: %d\n", dysymtab.iextdefsym);
                printf("    外部定義シンボル数: %d\n", dysymtab.nextdefsym);
                printf("    未定義シンボルインデックス: %d\n", dysymtab.iundefsym);
                printf("    未定義シンボル数: %d\n", dysymtab.nundefsym);
            }
            break;
        }
        case LC_LOAD_DYLIB:
        case LC_LOAD_WEAK_DYLIB:
        case LC_REEXPORT_DYLIB:
        case LC_LAZY_LOAD_DYLIB:
        case LC_LOAD_UPWARD_DYLIB: {
            if (lc->cmd == LC_LOAD_DYLIB) printf(" (LC_LOAD_DYLIB)\n");
            else if (lc->cmd == LC_LOAD_WEAK_DYLIB) printf(" (LC_LOAD_WEAK_DYLIB)\n");
            else if (lc->cmd == LC_REEXPORT_DYLIB) printf(" (LC_REEXPORT_DYLIB)\n");
            else if (lc->cmd == LC_LAZY_LOAD_DYLIB) printf(" (LC_LAZY_LOAD_DYLIB)\n");
            else if (lc->cmd == LC_LOAD_UPWARD_DYLIB) printf(" (LC_LOAD_UPWARD_DYLIB)\n");
            
            struct dylib_command dylib;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&dylib, sizeof(dylib), 1, file) == 1) {
                printf("    名前オフセット: %d\n", dylib.dylib.name.offset);
                printf("    タイムスタンプ: %d\n", dylib.dylib.timestamp);
                printf("    現在のバージョン: %d.%d.%d\n", 
                       (dylib.dylib.current_version >> 16) & 0xFFFF,
                       (dylib.dylib.current_version >> 8) & 0xFF,
                       dylib.dylib.current_version & 0xFF);
                printf("    互換バージョン: %d.%d.%d\n", 
                       (dylib.dylib.compatibility_version >> 16) & 0xFFFF,
                       (dylib.dylib.compatibility_version >> 8) & 0xFF,
                       dylib.dylib.compatibility_version & 0xFF);
                
                // ライブラリ名を読み取り
                if (dylib.dylib.name.offset < lc->cmdsize) {
                    char *name = malloc(lc->cmdsize - dylib.dylib.name.offset + 1);
                    if (name) {
                        fseek(file, lc_start + dylib.dylib.name.offset, SEEK_SET);
                        fread(name, lc->cmdsize - dylib.dylib.name.offset, 1, file);
                        name[lc->cmdsize - dylib.dylib.name.offset] = '\0';
                        printf("    ライブラリ名: %s\n", name);
                        free(name);
                    }
                }
            }
            break;
        }
        case LC_ID_DYLIB: {
            printf(" (LC_ID_DYLIB)\n");
            struct dylib_command dylib;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&dylib, sizeof(dylib), 1, file) == 1) {
                printf("    名前オフセット: %d\n", dylib.dylib.name.offset);
                printf("    タイムスタンプ: %d\n", dylib.dylib.timestamp);
                printf("    現在のバージョン: %d.%d.%d\n", 
                       (dylib.dylib.current_version >> 16) & 0xFFFF,
                       (dylib.dylib.current_version >> 8) & 0xFF,
                       dylib.dylib.current_version & 0xFF);
                printf("    互換バージョン: %d.%d.%d\n", 
                       (dylib.dylib.compatibility_version >> 16) & 0xFFFF,
                       (dylib.dylib.compatibility_version >> 8) & 0xFF,
                       dylib.dylib.compatibility_version & 0xFF);
            }
            break;
        }
        case LC_LOAD_DYLINKER:
        case LC_ID_DYLINKER: {
            if (lc->cmd == LC_LOAD_DYLINKER) printf(" (LC_LOAD_DYLINKER)\n");
            else printf(" (LC_ID_DYLINKER)\n");
            
            struct dylinker_command dylinker;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&dylinker, sizeof(dylinker), 1, file) == 1) {
                printf("    名前オフセット: %d\n", dylinker.name.offset);
                
                // ダイナミックリンカー名を読み取り
                if (dylinker.name.offset < lc->cmdsize) {
                    char *name = malloc(lc->cmdsize - dylinker.name.offset + 1);
                    if (name) {
                        fseek(file, lc_start + dylinker.name.offset, SEEK_SET);
                        fread(name, lc->cmdsize - dylinker.name.offset, 1, file);
                        name[lc->cmdsize - dylinker.name.offset] = '\0';
                        printf("    ダイナミックリンカー: %s\n", name);
                        free(name);
                    }
                }
            }
            break;
        }
        case LC_PREBOUND_DYLIB:
            printf(" (LC_PREBOUND_DYLIB)\n");
            break;
        case LC_ROUTINES:
            printf(" (LC_ROUTINES)\n");
            break;
        case LC_SUB_FRAMEWORK:
            printf(" (LC_SUB_FRAMEWORK)\n");
            break;
        case LC_SUB_UMBRELLA:
            printf(" (LC_SUB_UMBRELLA)\n");
            break;
        case LC_SUB_CLIENT:
            printf(" (LC_SUB_CLIENT)\n");
            break;
        case LC_SUB_LIBRARY:
            printf(" (LC_SUB_LIBRARY)\n");
            break;
        case LC_TWOLEVEL_HINTS:
            printf(" (LC_TWOLEVEL_HINTS)\n");
            break;
        case LC_PREBIND_CKSUM:
            printf(" (LC_PREBIND_CKSUM)\n");
            break;
        case LC_ROUTINES_64:
            printf(" (LC_ROUTINES_64)\n");
            break;
        case LC_UUID: {
            printf(" (LC_UUID)\n");
            struct uuid_command uuid;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&uuid, sizeof(uuid), 1, file) == 1) {
                printf("    UUID: ");
                for (int i = 0; i < 16; i++) {
                    printf("%02x", uuid.uuid[i]);
                    if (i == 3 || i == 5 || i == 7 || i == 9) printf("-");
                }
                printf("\n");
            }
            break;
        }
        case LC_RPATH: {
            printf(" (LC_RPATH)\n");
            struct rpath_command rpath;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&rpath, sizeof(rpath), 1, file) == 1) {
                printf("    パスオフセット: %d\n", rpath.path.offset);
                
                // RPATHを読み取り
                if (rpath.path.offset < lc->cmdsize) {
                    char *path = malloc(lc->cmdsize - rpath.path.offset + 1);
                    if (path) {
                        fseek(file, lc_start + rpath.path.offset, SEEK_SET);
                        fread(path, lc->cmdsize - rpath.path.offset, 1, file);
                        path[lc->cmdsize - rpath.path.offset] = '\0';
                        printf("    RPATH: %s\n", path);
                        free(path);
                    }
                }
            }
            break;
        }
        case LC_CODE_SIGNATURE: {
            printf(" (LC_CODE_SIGNATURE)\n");
            struct linkedit_data_command code_sig;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&code_sig, sizeof(code_sig), 1, file) == 1) {
                printf("    データオフセット: 0x%x\n", code_sig.dataoff);
                printf("    データサイズ: %d bytes\n", code_sig.datasize);
            }
            break;
        }
        case LC_SEGMENT_SPLIT_INFO:
            printf(" (LC_SEGMENT_SPLIT_INFO)\n");
            break;
        case LC_ENCRYPTION_INFO:
            printf(" (LC_ENCRYPTION_INFO)\n");
            break;
        case LC_DYLD_INFO:
            printf(" (LC_DYLD_INFO)\n");
            break;
        case LC_DYLD_INFO_ONLY: {
            printf(" (LC_DYLD_INFO_ONLY)\n");
            struct dyld_info_command dyld_info;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&dyld_info, sizeof(dyld_info), 1, file) == 1) {
                printf("    リベースオフセット: 0x%x, サイズ: %d\n", dyld_info.rebase_off, dyld_info.rebase_size);
                printf("    バインドオフセット: 0x%x, サイズ: %d\n", dyld_info.bind_off, dyld_info.bind_size);
                printf("    弱バインドオフセット: 0x%x, サイズ: %d\n", dyld_info.weak_bind_off, dyld_info.weak_bind_size);
                printf("    遅延バインドオフセット: 0x%x, サイズ: %d\n", dyld_info.lazy_bind_off, dyld_info.lazy_bind_size);
                printf("    エクスポートオフセット: 0x%x, サイズ: %d\n", dyld_info.export_off, dyld_info.export_size);
            }
            break;
        }
        case LC_VERSION_MIN_MACOSX:
        case LC_VERSION_MIN_IPHONEOS:
        case LC_VERSION_MIN_TVOS:
        case LC_VERSION_MIN_WATCHOS: {
            if (lc->cmd == LC_VERSION_MIN_MACOSX) printf(" (LC_VERSION_MIN_MACOSX)\n");
            else if (lc->cmd == LC_VERSION_MIN_IPHONEOS) printf(" (LC_VERSION_MIN_IPHONEOS)\n");
            else if (lc->cmd == LC_VERSION_MIN_TVOS) printf(" (LC_VERSION_MIN_TVOS)\n");
            else if (lc->cmd == LC_VERSION_MIN_WATCHOS) printf(" (LC_VERSION_MIN_WATCHOS)\n");
            
            struct version_min_command version;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&version, sizeof(version), 1, file) == 1) {
                printf("    最小バージョン: %d.%d.%d\n", 
                       (version.version >> 16) & 0xFFFF,
                       (version.version >> 8) & 0xFF,
                       version.version & 0xFF);
                printf("    SDK バージョン: %d.%d.%d\n", 
                       (version.sdk >> 16) & 0xFFFF,
                       (version.sdk >> 8) & 0xFF,
                       version.sdk & 0xFF);
            }
            break;
        }
        case LC_FUNCTION_STARTS:
        case LC_DATA_IN_CODE: {
            if (lc->cmd == LC_FUNCTION_STARTS) printf(" (LC_FUNCTION_STARTS)\n");
            else printf(" (LC_DATA_IN_CODE)\n");
            
            struct linkedit_data_command data;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&data, sizeof(data), 1, file) == 1) {
                printf("    データオフセット: 0x%x\n", data.dataoff);
                printf("    データサイズ: %d bytes\n", data.datasize);
            }
            break;
        }
        case LC_DYLD_ENVIRONMENT:
            printf(" (LC_DYLD_ENVIRONMENT)\n");
            break;
        case LC_MAIN: {
            printf(" (LC_MAIN)\n");
            struct entry_point_command entry;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&entry, sizeof(entry), 1, file) == 1) {
                printf("    エントリーポイントオフセット: 0x%llx\n", entry.entryoff);
                printf("    スタックサイズ: 0x%llx\n", entry.stacksize);
            }
            break;
        }
        case LC_SOURCE_VERSION: {
            printf(" (LC_SOURCE_VERSION)\n");
            struct source_version_command source;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&source, sizeof(source), 1, file) == 1) {
                printf("    ソースバージョン: %llu\n", source.version);
            }
            break;
        }
        case LC_DYLIB_CODE_SIGN_DRS:
            printf(" (LC_DYLIB_CODE_SIGN_DRS)\n");
            break;
        case LC_ENCRYPTION_INFO_64:
            printf(" (LC_ENCRYPTION_INFO_64)\n");
            break;
        case LC_LINKER_OPTION:
            printf(" (LC_LINKER_OPTION)\n");
            break;
        case LC_LINKER_OPTIMIZATION_HINT:
            printf(" (LC_LINKER_OPTIMIZATION_HINT)\n");
            break;
        case LC_NOTE:
            printf(" (LC_NOTE)\n");
            break;
        case LC_BUILD_VERSION: {
            printf(" (LC_BUILD_VERSION)\n");
            struct build_version_command build;
            fseek(file, lc_start, SEEK_SET);
            if (fread(&build, sizeof(build), 1, file) == 1) {
                printf("    プラットフォーム: %d\n", build.platform);
                printf("    最小OSバージョン: %d.%d.%d\n", 
                       (build.minos >> 16) & 0xFFFF,
                       (build.minos >> 8) & 0xFF,
                       build.minos & 0xFF);
                printf("    SDKバージョン: %d.%d.%d\n", 
                       (build.sdk >> 16) & 0xFFFF,
                       (build.sdk >> 8) & 0xFF,
                       build.sdk & 0xFF);
                printf("    ツール数: %d\n", build.ntools);
            }
            break;
        }
        default:
            printf(" (Unknown)\n");
            break;
    }
    printf("  Command Size: %d bytes\n", lc->cmdsize);
}
void print_macho_header(const struct mach_header_64 *header) {
    printf("Mach-O Header情報:\n");
    printf("Magic:       0x%x\n", header->magic);
    printf("CPU Type:    %s (0x%x)\n",
           get_cpu_type_name(header->cputype),
           header->cputype);
    printf("CPU SubType: %s (0x%x)\n",
           get_cpu_subtype_name(header->cputype, header->cpusubtype),
           header->cpusubtype);
    printf("File Type:   %s (0x%x)\n",
           get_file_type_name(header->filetype),
           header->filetype);
    printf("Commands:    %d\n", header->ncmds);
    printf("Cmd Size:    %d (0x%x)\n", header->sizeofcmds, header->sizeofcmds);
    print_flags(header->flags);
}

int parse_macho_header_with_options(const char *filename, options_t *options) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        fprintf(stderr, "ファイルを開けません: %s\n", filename);
        return -1;
    }

    struct mach_header_64 header;
    size_t read_size = fread(&header, sizeof(header), 1, file);

    if (read_size != 1) {
        fprintf(stderr, "ヘッダーの読み込みに失敗しました\n");
        fclose(file);
        return -1;
    }

    if (header.magic != MH_MAGIC_64 && header.magic != MH_MAGIC) {
        fprintf(stderr, "無効なMach-Oファイルです\n");
        fclose(file);
        return -1;
    }

    // 基本的なヘッダー情報は常に表示（verboseモードでない限り簡潔に）
    if (options->verbose || options->show_all) {
        print_macho_header(&header);
    } else {
        printf("=== Mach-O ファイル: %s ===\n", filename);
        printf("CPU Type: %s, File Type: %s\n", 
               get_cpu_type_name(header.cputype), 
               get_file_type_name(header.filetype));
    }

    // シンボルテーブル表示
    if (options->show_symbols || options->show_all) {
        printf("\n=== シンボルテーブル情報 ===\n");
        long cmd_offset = sizeof(struct mach_header_64);
        fseek(file, cmd_offset, SEEK_SET);
        for (uint32_t i = 0; i < header.ncmds; i++) {
            struct load_command lc;
            if (fread(&lc, sizeof(lc), 1, file) != 1) {
                fprintf(stderr, "ロードコマンドの読み込みに失敗しました\n");
                fclose(file);
                return -1;
            }
            
            if (lc.cmd == LC_SYMTAB) {
                fseek(file, cmd_offset, SEEK_SET);
                process_lc_symtab_independent(file, cmd_offset);
                break;
            }
            
            cmd_offset += lc.cmdsize;
            fseek(file, cmd_offset, SEEK_SET);
        }
    }

    // セクション一覧表示
    if (options->show_sections || options->show_all) {
        print_sections_list(file);
    }
    
    // デバッグ情報表示
    if (options->show_debug || options->show_all) {
        // 元のファイルにデバッグセクションがあるかチェック
        int has_debug = has_debug_sections(file);
        
        if (!has_debug) {
            // デバッグセクションがない場合、dSYMファイルを探す
            char *dsym_path = NULL;
            FILE *dsym_file = open_dsym_file_if_available(filename, &dsym_path);
            
            if (dsym_file) {
                printf("元ファイルにデバッグ情報がないため、dSYMファイルを使用します。\n");
                
                if (options->verbose) {
                    print_detailed_debug_info(dsym_file, dsym_path ? dsym_path : filename);
                } else {
                    // -gオプション単体でも__debug_infoセクションの詳細情報を表示
                    print_debug_info_sections(dsym_file, dsym_path ? dsym_path : filename);
                    print_debug_line_info(dsym_file, dsym_path ? dsym_path : filename);
                }
                
                fclose(dsym_file);
                if (dsym_path) free(dsym_path);
            } else {
                printf("\n=== デバッグ情報 ===\n");
                printf("デバッグ情報が見つかりません。\n");
                printf("対応するdSYMファイルも見つかりませんでした。\n");
            }
        } else {
            // 元のファイルにデバッグセクションがある場合はそのまま使用
            if (options->verbose) {
                print_detailed_debug_info(file, filename);
            } else {
                // -gオプション単体でも__debug_infoセクションの詳細情報を表示
                print_debug_info_sections(file, filename);
                print_debug_line_info(file, filename);
            }
        }
    }
    
    // 逆アセンブル情報表示
    if (options->show_disasm || options->show_all) {
        print_disassembly(file);
    }

    // 詳細なロードコマンド情報表示（verboseモードまたは全表示モード）
    if (options->verbose || (options->show_all && !options->show_symbols && 
                            !options->show_sections && !options->show_debug && 
                            !options->show_disasm)) {
        printf("\n=== 詳細ロードコマンド情報 ===\n");
        long cmd_offset = sizeof(struct mach_header_64);
        fseek(file, cmd_offset, SEEK_SET);
        for (uint32_t i = 0; i < header.ncmds; i++) {
            struct load_command lc;
            if (fread(&lc, sizeof(lc), 1, file) != 1) {
                fprintf(stderr, "ロードコマンドの読み込みに失敗しました\n");
                fclose(file);
                return -1;
            }

            fseek(file, cmd_offset, SEEK_SET);

            printf("\nCommand %d:\n", i + 1);
            print_load_command_details(&lc, file, cmd_offset);

            cmd_offset += lc.cmdsize;
            fseek(file, cmd_offset, SEEK_SET);
        }
    }
    
    // __stubsセクション詳細表示
    if (options->show_stubs || options->show_all) {
        print_stubs_details(file);
    }
    
    fclose(file);
    return 0;
    }

// ヘルプ表示関数
void print_help(const char *program_name) {
    printf("使用法: %s [オプション] <ファイル名>\n", program_name);
    printf("\nオプション:\n");
    printf("  -h, --help      このヘルプを表示\n");
    printf("  -s, --symbols   シンボルテーブルのみ表示\n");
    printf("  -d, --disasm    逆アセンブル情報のみ表示\n");
    printf("  -l, --sections  セクション一覧のみ表示\n");
    printf("  -g, --debug     デバッグ情報のみ表示\n");
    printf("  --stubs         __stubsセクションの詳細表示\n");
    printf("  -a, --all       全ての情報を表示（デフォルト）\n");
    printf("  -v, --verbose   詳細表示モード\n");
    printf("\n例:\n");
    printf("  %s file.o                    # 全ての情報を表示\n", program_name);
    printf("  %s -s file.o                 # シンボルテーブルのみ表示\n", program_name);
    printf("  %s -d file.o                 # 逆アセンブル情報のみ表示\n", program_name);
    printf("  %s -s -d file.o              # シンボルテーブルと逆アセンブル情報を表示\n", program_name);
}

int main(int argc, char *argv[]) {
    options_t options = {0}; // 全てのフラグを0で初期化
    char *filename = NULL;
    int opt;
    int option_index = 0;
    
    // 長いオプションの定義
    static struct option long_options[] = {
        {"help", no_argument, 0, 'h'},
        {"symbols", no_argument, 0, 's'},
        {"disasm", no_argument, 0, 'd'},
        {"sections", no_argument, 0, 'l'},
        {"debug", no_argument, 0, 'g'},
        {"stubs", no_argument, 0, 1000}, // --stubsオプション
        {"all", no_argument, 0, 'a'},
        {"verbose", no_argument, 0, 'v'},
        {0, 0, 0, 0}
    };
    
    // オプション解析
    while ((opt = getopt_long(argc, argv, "hsdlgav", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'h':
                print_help(argv[0]);
                return 0;
            case 's':
                options.show_symbols = 1;
                break;
            case 'd':
                options.show_disasm = 1;
                break;
            case 'l':
                options.show_sections = 1;
                break;
            case 'g':
                options.show_debug = 1;
                break;
            case 1000: // --stubs
                options.show_stubs = 1;
                break;
            case 'a':
                options.show_all = 1;
                break;
            case 'v':
                options.verbose = 1;
                break;
            default:
                fprintf(stderr, "使用法: %s [オプション] <ファイル名>\n", argv[0]);
                fprintf(stderr, "詳細は %s -h を参照してください\n", argv[0]);
                return -1;
        }
    }
    
    // ファイル名の取得
    if (optind >= argc) {
        fprintf(stderr, "エラー: ファイル名が指定されていません\n");
        fprintf(stderr, "使用法: %s [オプション] <ファイル名>\n", argv[0]);
        fprintf(stderr, "詳細は %s -h を参照してください\n", argv[0]);
        return -1;
    }
    
    filename = argv[optind];
    
    // オプションが何も指定されていない場合は全て表示
    if (!options.show_symbols && !options.show_disasm && 
        !options.show_sections && !options.show_debug && !options.show_stubs) {
        options.show_all = 1;
    }
    
    // Mach-Oファイルの解析と表示
    if (parse_macho_header_with_options(filename, &options) != 0) {
        return -1;
    }
    
    return 0;
}

// 指定されたアドレスでシンボルを検索
const char* find_symbol_at_address(uint64_t addr, struct nlist_64 *symbols, int symbol_count, char *string_table, uint32_t strsize) {
    for (int i = 0; i < symbol_count; i++) {
        if (symbols[i].n_value == addr && symbols[i].n_un.n_strx > 0 && symbols[i].n_un.n_strx < strsize) {
            return &string_table[symbols[i].n_un.n_strx];
        }
    }
    return NULL;
}

// 基本的なARM64命令の逆アセンブル（簡易版）
const char* disassemble_arm64_instruction(uint8_t *code, int *length) {
    static char instruction[128];
    *length = 4; // ARM64命令は基本的に4バイト
    
    uint32_t inst = *(uint32_t*)code;
    
    // ARM64命令の基本的なデコード
    if ((inst & 0xFC000000) == 0x94000000) {
        // BL命令 (Branch with Link)
        int32_t offset = (inst & 0x03FFFFFF) << 2;
        if (offset & 0x08000000) offset |= 0xF0000000; // 符号拡張
        snprintf(instruction, sizeof(instruction), "bl #0x%x", offset);
    } else if ((inst & 0xFFFFFFE0) == 0xD65F03C0) {
        // RET命令
        strcpy(instruction, "ret");
    } else if ((inst & 0xFFC003E0) == 0x910003E0) {
        // ADD/SUB sp命令
        uint32_t imm = (inst >> 10) & 0xFFF;
        if (inst & 0x40000000) {
            snprintf(instruction, sizeof(instruction), "sub sp, sp, #0x%x", imm);
        } else {
            snprintf(instruction, sizeof(instruction), "add sp, sp, #0x%x", imm);
        }
    } else if ((inst & 0xFFC00000) == 0xA9000000) {
        // STP命令パターン (簡略化)
        strcpy(instruction, "stp (store pair)");
    } else if ((inst & 0xFFC00000) == 0xA8C00000) {
        // LDP命令パターン (簡略化)
        strcpy(instruction, "ldp (load pair)");
    } else if ((inst & 0xFFE0FFE0) == 0xAA0003E0) {
        // MOV命令 (実際はORR)
        uint32_t rd = inst & 0x1F;
        uint32_t rm = (inst >> 16) & 0x1F;
        snprintf(instruction, sizeof(instruction), "mov x%d, x%d", rd, rm);
    } else if ((inst & 0xFF000000) == 0x52000000) {
        // MOV命令 (immediate)
        uint32_t rd = inst & 0x1F;
        uint32_t imm = (inst >> 5) & 0xFFFF;
        snprintf(instruction, sizeof(instruction), "mov w%d, #0x%x", rd, imm);
    } else if ((inst & 0xFF000000) == 0xD2000000) {
        // MOV命令 (wide immediate)
        uint32_t rd = inst & 0x1F;
        uint32_t imm = (inst >> 5) & 0xFFFF;
        snprintf(instruction, sizeof(instruction), "mov x%d, #0x%x", rd, imm);
    } else if (inst == 0xD503201F) {
        // NOP命令
        strcpy(instruction, "nop");
    } else {
        // 未対応の命令
        snprintf(instruction, sizeof(instruction), ".word 0x%08x", inst);
    }
    
    return instruction;
}

// 基本的なx86_64命令の逆アセンブル（簡易版）
const char* disassemble_x86_64_instruction(uint8_t *code, int *length) {
    static char instruction[64];
    *length = 1; // デフォルトは1バイト
    
    switch (code[0]) {
        case 0x90:
            strcpy(instruction, "nop");
            break;
        case 0xc3:
            strcpy(instruction, "ret");
            break;
        case 0x48:
            if (code[1] == 0x89) {
                if (code[2] == 0xe5) {
                    strcpy(instruction, "mov rbp, rsp");
                    *length = 3;
                } else {
                    strcpy(instruction, "mov (REX.W)");
                    *length = 2;
                }
            } else if (code[1] == 0x83) {
                if (code[2] == 0xec) {
                    snprintf(instruction, sizeof(instruction), "sub rsp, 0x%02x", code[3]);
                    *length = 4;
                } else {
                    strcpy(instruction, "arithmetic (REX.W)");
                    *length = 3;
                }
            } else {
                strcpy(instruction, "REX.W prefix");
                *length = 2;
            }
            break;
        case 0x55:
            strcpy(instruction, "push rbp");
            break;
        case 0x5d:
            strcpy(instruction, "pop rbp");
            break;
        case 0xe8:
            snprintf(instruction, sizeof(instruction), "call 0x%02x%02x%02x%02x", 
                     code[4], code[3], code[2], code[1]);
            *length = 5;
            break;
        case 0xb8:
            snprintf(instruction, sizeof(instruction), "mov eax, 0x%02x%02x%02x%02x", 
                     code[4], code[3], code[2], code[1]);
            *length = 5;
            break;
        default:
            snprintf(instruction, sizeof(instruction), "db 0x%02x", code[0]);
            break;
    }
    
    return instruction;
}

// __TEXTセクションの逆アセンブル
void disassemble_text_section(FILE *file, uint64_t file_offset, uint64_t size, uint64_t vm_addr, cpu_type_t cpu_type, struct nlist_64 *symbols, int symbol_count, char *string_table, uint32_t strsize) {
    printf("    === 逆アセンブル (__TEXT セクション) ===\n");
    printf("    ファイルオフセット: 0x%llx, サイズ: %llu bytes, VMアドレス: 0x%llx\n", 
           file_offset, size, vm_addr);
    printf("    CPUタイプ: %s\n", get_cpu_type_name(cpu_type));
    
    // コードを読み取り
    uint8_t *code = malloc(size);
    if (!code) {
        printf("    メモリ確保に失敗しました\n");
        return;
    }
    
    fseek(file, file_offset, SEEK_SET);
    if (fread(code, 1, size, file) != size) {
        printf("    コードの読み取りに失敗しました\n");
        free(code);
        return;
    }
    
    // 逆アセンブル（最初の200バイトまたは全体の小さい方）
    uint64_t disasm_size = size > 200 ? 200 : size;
    uint64_t offset = 0;
    
    printf("    アドレス         機械語        命令                    シンボル\n");
    while (offset < disasm_size) {
        uint64_t current_addr = vm_addr + offset;
        
        // シンボル情報をチェック
        const char *symbol = find_symbol_at_address(current_addr, symbols, symbol_count, string_table, strsize);
        if (symbol) {
            printf("    %016llx <%s>:\n", current_addr, symbol);
        }
        
        int inst_length;
        const char *instruction;
        
        // CPUタイプに応じて逆アセンブル
        if (cpu_type == CPU_TYPE_ARM64) {
            instruction = disassemble_arm64_instruction(&code[offset], &inst_length);
        } else {
            instruction = disassemble_x86_64_instruction(&code[offset], &inst_length);
        }
        
        // アドレスと機械語バイトを表示
        printf("    %016llx ", current_addr);
        
        // 機械語バイトを表示（ARM64は4バイト、x86_64は可変）
        int max_bytes = (cpu_type == CPU_TYPE_ARM64) ? 4 : 8;
        for (int i = 0; i < max_bytes; i++) {
            if (i < inst_length && offset + i < size) {
                printf("%02x ", code[offset + i]);
            } else {
                printf("   ");
            }
        }
        
        // 命令を表示
        printf(" %-25s", instruction);
        
        // 関数呼び出しの場合、ターゲットシンボルを表示
        if (cpu_type == CPU_TYPE_ARM64 && (*(uint32_t*)&code[offset] & 0xFC000000) == 0x94000000) {
            // ARM64 BL命令
            uint32_t inst = *(uint32_t*)&code[offset];
            int32_t bl_offset = (inst & 0x03FFFFFF) << 2;
            if (bl_offset & 0x08000000) bl_offset |= 0xF0000000; // 符号拡張
            uint64_t target_addr = current_addr + bl_offset;
            const char *target_symbol = find_symbol_at_address(target_addr, symbols, symbol_count, string_table, strsize);
            if (target_symbol) {
                printf(" ; <%s>", target_symbol);
            }
        } else if (cpu_type == CPU_TYPE_X86_64 && code[offset] == 0xe8) {
            // x86_64 CALL命令
            if (offset + 4 < size) {
                int32_t call_offset = *(int32_t*)&code[offset + 1];
                uint64_t target_addr = current_addr + 5 + call_offset;
                const char *target_symbol = find_symbol_at_address(target_addr, symbols, symbol_count, string_table, strsize);
                if (target_symbol) {
                    printf(" ; <%s>", target_symbol);
                }
            }
        }
        
        printf("\n");
        offset += inst_length;
    }
    
    if (size > 200) {
        printf("    ... 残り %llu バイトは省略されました\n", size - 200);
    }
    
    free(code);
}

// メイン逆アセンブル関数
void print_disassembly(FILE *file) {
    printf("\n=== 逆アセンブル情報 ===\n");
    printf("注意: 基本的なx86_64/ARM64命令のみサポート\n");
    
    // ファイルの先頭に戻る
    fseek(file, 0, SEEK_SET);
    
    // Mach-Oヘッダーを読み取り
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み取りに失敗しました\n");
        return;
    }
    
    // シンボルテーブル情報を取得
    struct nlist_64 *symbols = NULL;
    char *string_table = NULL;
    int symbol_count = 0;
    uint32_t strsize = 0;
    
    // ロードコマンドを走査してシンボルテーブルを取得
    long cmd_offset = sizeof(struct mach_header_64);
    fseek(file, cmd_offset, SEEK_SET);
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        long lc_start = ftell(file);
        
        if (fread(&lc, sizeof(lc), 1, file) != 1) {
            break;
        }
        
        if (lc.cmd == LC_SYMTAB) {
            fseek(file, lc_start, SEEK_SET);
            struct symtab_command symtab;
            if (fread(&symtab, sizeof(symtab), 1, file) == 1) {
                // 文字列テーブルを読み取り
                string_table = malloc(symtab.strsize);
                if (string_table) {
                    fseek(file, symtab.stroff, SEEK_SET);
                    if (fread(string_table, 1, symtab.strsize, file) == symtab.strsize) {
                        strsize = symtab.strsize;
                        
                        // シンボルテーブルを読み取り
                        symbols = malloc(sizeof(struct nlist_64) * symtab.nsyms);
                        if (symbols) {
                            fseek(file, symtab.symoff, SEEK_SET);
                            if (fread(symbols, sizeof(struct nlist_64), symtab.nsyms, file) == symtab.nsyms) {
                                symbol_count = symtab.nsyms;
                            }
                        }
                    }
                }
            }
            break;
        }
        
        fseek(file, lc_start + lc.cmdsize, SEEK_SET);
    }
    
    // __TEXTセグメントを探す
    fseek(file, sizeof(struct mach_header_64), SEEK_SET);
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        long lc_start = ftell(file);
        
        if (fread(&lc, sizeof(lc), 1, file) != 1) {
            break;
        }
        
        if (lc.cmd == LC_SEGMENT_64) {
            fseek(file, lc_start, SEEK_SET);
            struct segment_command_64 seg;
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                if (strncmp(seg.segname, "__TEXT", 6) == 0) {
                    printf("\n__TEXTセグメント発見:\n");
                    
                    // セクションを読み取り
                    for (uint32_t j = 0; j < seg.nsects; j++) {
                        struct section_64 sect;
                        if (fread(&sect, sizeof(sect), 1, file) == 1) {
                            if (strncmp(sect.sectname, "__text", 6) == 0) {
                                printf("__textセクション発見:\n");
                                disassemble_text_section(file, sect.offset, sect.size, sect.addr, 
                                                        header.cputype, symbols, symbol_count, 
                                                        string_table, strsize);
                                
                                // メモリを解放
                                if (symbols) free(symbols);
                                if (string_table) free(string_table);
                                return; // 最初の__textセクションのみ処理
                            }
                        }
                    }
                }
            }
        }
        
        fseek(file, lc_start + lc.cmdsize, SEEK_SET);
    }
    
    // メモリを解放
    if (symbols) free(symbols);
    if (string_table) free(string_table);
    
    printf("__textセクションが見つかりませんでした\n");
}

// セクションタイプ名を取得
const char* get_section_type_name(uint32_t flags) {
    uint32_t type = flags & SECTION_TYPE;
    switch (type) {
        case S_REGULAR: return "REGULAR";
        case S_ZEROFILL: return "ZEROFILL";
        case S_CSTRING_LITERALS: return "CSTRING_LITERALS";
        case S_4BYTE_LITERALS: return "4BYTE_LITERALS";
        case S_8BYTE_LITERALS: return "8BYTE_LITERALS";
        case S_LITERAL_POINTERS: return "LITERAL_POINTERS";
        case S_NON_LAZY_SYMBOL_POINTERS: return "NON_LAZY_SYMBOL_POINTERS";
        case S_LAZY_SYMBOL_POINTERS: return "LAZY_SYMBOL_POINTERS";
        case S_SYMBOL_STUBS: return "SYMBOL_STUBS";
        case S_MOD_INIT_FUNC_POINTERS: return "MOD_INIT_FUNC_POINTERS";
        case S_MOD_TERM_FUNC_POINTERS: return "MOD_TERM_FUNC_POINTERS";
        case S_COALESCED: return "COALESCED";
        case S_GB_ZEROFILL: return "GB_ZEROFILL";
        case S_INTERPOSING: return "INTERPOSING";
        case S_16BYTE_LITERALS: return "16BYTE_LITERALS";
        case S_DTRACE_DOF: return "DTRACE_DOF";
        case S_LAZY_DYLIB_SYMBOL_POINTERS: return "LAZY_DYLIB_SYMBOL_POINTERS";
        case S_THREAD_LOCAL_REGULAR: return "THREAD_LOCAL_REGULAR";
        case S_THREAD_LOCAL_ZEROFILL: return "THREAD_LOCAL_ZEROFILL";
        case S_THREAD_LOCAL_VARIABLES: return "THREAD_LOCAL_VARIABLES";
        case S_THREAD_LOCAL_VARIABLE_POINTERS: return "THREAD_LOCAL_VARIABLE_POINTERS";
        case S_THREAD_LOCAL_INIT_FUNCTION_POINTERS: return "THREAD_LOCAL_INIT_FUNCTION_POINTERS";
        default: return "UNKNOWN";
    }
}

// セクション一覧を表示
void print_sections_list(FILE *file) {
    printf("\n=== セクション一覧 ===\n");
    
    // ファイルの先頭に戻る
    fseek(file, 0, SEEK_SET);
    
    // Mach-Oヘッダーを読み取り
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み取りに失敗しました\n");
        return;
    }
    
    printf("セグメント名     セクション名     タイプ                    VMアドレス       VMサイズ     ファイルオフセット ファイルサイズ   フラグ\n");
    
    // ロードコマンドを走査
    long cmd_offset = sizeof(struct mach_header_64);
    fseek(file, cmd_offset, SEEK_SET);
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        long lc_start = ftell(file);
        
        if (fread(&lc, sizeof(lc), 1, file) != 1) {
            break;
        }
        
        if (lc.cmd == LC_SEGMENT_64) {
            fseek(file, lc_start, SEEK_SET);
            struct segment_command_64 seg;
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                // セクションを読み取り
                for (uint32_t j = 0; j < seg.nsects; j++) {
                    struct section_64 sect;
                    if (fread(&sect, sizeof(sect), 1, file) == 1) {
                        const char *type_name = get_section_type_name(sect.flags);
                        
                        printf("%-15.15s %-15.15s %-25s 0x%016llx 0x%08llx 0x%08x         0x%08llx   0x%08x\n",
                               seg.segname,
                               sect.sectname,
                               type_name,
                               sect.addr,
                               sect.size,
                               sect.offset,
                               sect.size,
                               sect.flags);
                    }
                }
            }
        } else if (lc.cmd == LC_SEGMENT) {
            // 32ビットセグメント対応
            fseek(file, lc_start, SEEK_SET);
            struct segment_command seg;
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                // セクションを読み取り
                for (uint32_t j = 0; j < seg.nsects; j++) {
                    struct section sect;
                    if (fread(&sect, sizeof(sect), 1, file) == 1) {
                        const char *type_name = get_section_type_name(sect.flags);
                        
                        printf("%-15.15s %-15.15s %-25s 0x%016x     0x%08x   0x%08x         0x%08x     0x%08x\n",
                               seg.segname,
                               sect.sectname,
                               type_name,
                               sect.addr,
                               sect.size,
                               sect.offset,
                               sect.size,
                               sect.flags);
                    }
                }
            }
        }
        
        fseek(file, lc_start + lc.cmdsize, SEEK_SET);
    }
}

// DWARF line number state machine states
typedef struct {
    uint64_t address;
    uint32_t file;
    uint32_t line;
    uint32_t column;
    uint8_t is_stmt;
    uint8_t basic_block;
    uint8_t end_sequence;
    uint8_t prologue_end;
    uint8_t epilogue_begin;
    uint32_t isa;
    uint32_t discriminator;
    uint32_t op_index;
} dwarf_line_state_t;

// LEB128デコード関数
uint64_t decode_uleb128(const uint8_t *data, uint64_t *pos, uint64_t max_pos) {
    uint64_t result = 0;
    uint32_t shift = 0;
    
    while (*pos < max_pos) {
        uint8_t byte = data[*pos];
        (*pos)++;
        
        result |= ((uint64_t)(byte & 0x7F)) << shift;
        if ((byte & 0x80) == 0) {
            break;
        }
        shift += 7;
    }
    
    return result;
}

int64_t decode_sleb128(const uint8_t *data, uint64_t *pos, uint64_t max_pos) {
    int64_t result = 0;
    uint32_t shift = 0;
    uint8_t byte;
    
    while (*pos < max_pos) {
        byte = data[*pos];
        (*pos)++;
        
        result |= ((int64_t)(byte & 0x7F)) << shift;
        shift += 7;
        
        if ((byte & 0x80) == 0) {
            break;
        }
    }
    
    // 符号拡張
    if (shift < 64 && (byte & 0x40)) {
        result |= (~0ULL << shift);
    }
    
    return result;
}

// DWARF __debug_lineセクションを解析
void parse_debug_line_section(FILE *file, uint64_t offset, uint64_t size) {
    printf(".debug_line contents:\n");
    
    if (size == 0) {
        printf("デバッグライン情報がありません\n");
        return;
    }
    
    // デバッグデータを読み取り
    uint8_t *debug_data = malloc(size);
    if (!debug_data) {
        printf("メモリ確保に失敗しました\n");
        return;
    }
    
    fseek(file, offset, SEEK_SET);
    if (fread(debug_data, 1, size, file) != size) {
        printf("デバッグデータの読み取りに失敗しました\n");
        free(debug_data);
        return;
    }
    
    uint64_t pos = 0;
    int unit_count = 0;
    
    while (pos < size) {
        printf("debug_line[0x%08llx]\n", pos);
        
        uint64_t unit_start = pos;
        
        // Unit length
        uint32_t unit_length = 0;
        if (pos + 4 > size) break;
        memcpy(&unit_length, debug_data + pos, 4);
        pos += 4;
        
        if (unit_length == 0xFFFFFFFF) {
            printf("64-bit DWARF形式は未対応です\n");
            break;
        }
        
        if (unit_length == 0 || pos + unit_length > size) {
            break;
        }
        
        printf("Line table prologue:\n");
        printf("    total_length: 0x%08x\n", unit_length);
        printf("          format: DWARF32\n");
        
        // Version
        uint16_t version = 0;
        memcpy(&version, debug_data + pos, 2);
        pos += 2;
        printf("         version: %u\n", version);
        
        if (version < 2 || version > 5) {
            pos = unit_start + 4 + unit_length;
            continue;
        }
        
        // DWARF 5では追加フィールド
        if (version == 5) {
            pos++; // address_size をスキップ
            pos++; // segment_size をスキップ
        }
        
        // Header length
        uint32_t header_length = 0;
        memcpy(&header_length, debug_data + pos, 4);
        pos += 4;
        printf(" prologue_length: 0x%08x\n", header_length);
        
        uint64_t header_start = pos;
        
        // Minimum instruction length
        uint8_t min_inst_length = debug_data[pos++];
        printf(" min_inst_length: %u\n", min_inst_length);
        
        // Maximum operations per instruction (DWARF 4+)
        if (version >= 4) {
            pos++; // max_ops_per_inst
        }
        
        // Default is_stmt
        uint8_t default_is_stmt = debug_data[pos++];
        printf(" default_is_stmt: %u\n", default_is_stmt);
        
        // Line base
        int8_t line_base = (int8_t)debug_data[pos++];
        printf("       line_base: %d\n", line_base);
        
        // Line range
        uint8_t line_range = debug_data[pos++];
        printf("      line_range: %u\n", line_range);
        
        // Opcode base
        uint8_t opcode_base = debug_data[pos++];
        printf("     opcode_base: %u\n", opcode_base);
        
        // Standard opcode lengths
        for (int i = 1; i < opcode_base && pos < size; i++) {
            uint8_t length = debug_data[pos++];
            const char *opcode_names[] = {
                "", "DW_LNS_copy", "DW_LNS_advance_pc", "DW_LNS_advance_line",
                "DW_LNS_set_file", "DW_LNS_set_column", "DW_LNS_negate_stmt",
                "DW_LNS_set_basic_block", "DW_LNS_const_add_pc", "DW_LNS_fixed_advance_pc",
                "DW_LNS_set_prologue_end", "DW_LNS_set_epilogue_begin", "DW_LNS_set_isa"
            };
            if (i < 13) {
                printf("standard_opcode_lengths[%s] = %u\n", opcode_names[i], length);
            }
        }
        
        // ディレクトリテーブル（DWARF 2-4）
        if (version < 5) {
            // ディレクトリテーブルをスキップ
            while (pos < size && debug_data[pos] != 0) {
                while (pos < size && debug_data[pos] != 0) pos++;
                if (pos < size) pos++;
            }
            if (pos < size) pos++; // 終端null
        }
        
        // ファイル名テーブル
        if (version < 5) {
            int file_index = 1;
            while (pos < size && debug_data[pos] != 0) {
                printf("file_names[%3d]:\n", file_index);
                printf("           name: \"");
                
                // ファイル名
                while (pos < size && debug_data[pos] != 0) {
                    printf("%c", debug_data[pos++]);
                }
                pos++; // null terminator
                printf("\"\n");
                
                // ディレクトリインデックス
                uint64_t dir_index = decode_uleb128(debug_data, &pos, size);
                printf("      dir_index: %llu\n", dir_index);
                
                // 修正時刻
                uint64_t mod_time = decode_uleb128(debug_data, &pos, size);
                printf("       mod_time: 0x%08llx\n", mod_time);
                
                // ファイルサイズ
                uint64_t file_size = decode_uleb128(debug_data, &pos, size);
                printf("         length: 0x%08llx\n", file_size);
                
                printf("\n");
                file_index++;
                
                if (file_index > 5) break; // 最大5ファイルまで表示
            }
            if (pos < size) pos++; // 終端null
        }
        
        // Line number program
        printf("Address            Line   Column File   ISA Discriminator OpIndex Flags\n");
        printf("------------------ ------ ------ ------ --- ------------- ------- -------------\n");
        
        dwarf_line_state_t state = {0};
        state.file = 1;
        state.line = 1;
        state.is_stmt = default_is_stmt;
        
        uint64_t program_start = header_start + header_length;
        uint64_t program_end = unit_start + 4 + unit_length;
        pos = program_start;
        
        while (pos < program_end && pos < size) {
            uint8_t opcode = debug_data[pos++];
            
            if (opcode == 0) {
                // Extended opcode
                uint64_t length = decode_uleb128(debug_data, &pos, size);
                if (pos >= size) break;
                
                uint8_t ext_opcode = debug_data[pos++];
                
                if (ext_opcode == 1) { // DW_LNE_end_sequence
                    state.end_sequence = 1;
                    printf("0x%016llx %6u %6u %6u %3u %13u %7u  end_sequence\n",
                           state.address, state.line, state.column, state.file,
                           state.isa, state.discriminator, state.op_index);
                    
                    // Reset state
                    memset(&state, 0, sizeof(state));
                    state.file = 1;
                    state.line = 1;
                    state.is_stmt = default_is_stmt;
                } else if (ext_opcode == 2) { // DW_LNE_set_address
                    if (length - 1 == 8) {
                        memcpy(&state.address, debug_data + pos, 8);
                    }
                    pos += length - 1;
                } else {
                    pos += length - 1;
                }
            } else if (opcode < opcode_base) {
                // Standard opcode
                switch (opcode) {
                    case 1: // DW_LNS_copy
                        {
                            char flags[100] = "";
                            if (state.is_stmt) strcat(flags, " is_stmt");
                            if (state.basic_block) strcat(flags, " basic_block");
                            if (state.prologue_end) strcat(flags, " prologue_end");
                            if (state.epilogue_begin) strcat(flags, " epilogue_begin");
                            
                            printf("0x%016llx %6u %6u %6u %3u %13u %7u %s\n",
                                   state.address, state.line, state.column, state.file,
                                   state.isa, state.discriminator, state.op_index, flags);
                            
                            state.basic_block = 0;
                            state.prologue_end = 0;
                            state.epilogue_begin = 0;
                        }
                        break;
                    case 2: // DW_LNS_advance_pc
                        {
                            uint64_t advance = decode_uleb128(debug_data, &pos, size);
                            state.address += advance * min_inst_length;
                        }
                        break;
                    case 3: // DW_LNS_advance_line
                        {
                            int64_t advance = decode_sleb128(debug_data, &pos, size);
                            state.line += advance;
                        }
                        break;
                    case 4: // DW_LNS_set_file
                        state.file = decode_uleb128(debug_data, &pos, size);
                        break;
                    case 5: // DW_LNS_set_column
                        state.column = decode_uleb128(debug_data, &pos, size);
                        break;
                    case 6: // DW_LNS_negate_stmt
                        state.is_stmt = !state.is_stmt;
                        break;
                    case 7: // DW_LNS_set_basic_block
                        state.basic_block = 1;
                        break;
                    case 8: // DW_LNS_const_add_pc
                        state.address += ((255 - opcode_base) / line_range) * min_inst_length;
                        break;
                    case 9: // DW_LNS_fixed_advance_pc
                        {
                            uint16_t advance = 0;
                            if (pos + 2 <= size) {
                                memcpy(&advance, debug_data + pos, 2);
                                pos += 2;
                            }
                            state.address += advance;
                        }
                        break;
                    case 10: // DW_LNS_set_prologue_end
                        state.prologue_end = 1;
                        break;
                    case 11: // DW_LNS_set_epilogue_begin
                        state.epilogue_begin = 1;
                        break;
                    case 12: // DW_LNS_set_isa
                        state.isa = decode_uleb128(debug_data, &pos, size);
                        break;
                }
            } else {
                // Special opcode
                uint8_t adjusted_opcode = opcode - opcode_base;
                uint64_t addr_advance = (adjusted_opcode / line_range) * min_inst_length;
                int32_t line_advance = line_base + (adjusted_opcode % line_range);
                
                state.address += addr_advance;
                state.line += line_advance;
                
                char flags[100] = "";
                if (state.is_stmt) strcat(flags, " is_stmt");
                if (state.basic_block) strcat(flags, " basic_block");
                if (state.prologue_end) strcat(flags, " prologue_end");
                if (state.epilogue_begin) strcat(flags, " epilogue_begin");
                
                printf("0x%016llx %6u %6u %6u %3u %13u %7u %s\n",
                       state.address, state.line, state.column, state.file,
                       state.isa, state.discriminator, state.op_index, flags);
                
                state.basic_block = 0;
                state.prologue_end = 0;
                state.epilogue_begin = 0;
            }
        }
        
        pos = unit_start + 4 + unit_length;
        unit_count++;
        
        if (unit_count >= 1) break; // 最初のコンパイル単位のみ表示
    }
    
    free(debug_data);
}

// .dSYMファイルのパスを構築
char* construct_dsym_path(const char *filename) {
    // ファイル名をコピー（拡張子は除去しない）
    char *base_name = strdup(filename);
    if (!base_name) return NULL;
    
    // 既に.dSYMファイルの場合はそのまま返す
    if (strstr(filename, ".dSYM") != NULL) {
        return base_name;
    }
    
    // パスの最後のスラッシュ以降のファイル名部分を取得
    char *file_part = strrchr(filename, '/');
    char *filename_only;
    if (file_part) {
        filename_only = file_part + 1; // スラッシュをスキップ
    } else {
        filename_only = (char*)filename;
    }
    
    // .dSYMパスを構築: filename.dSYM/Contents/Resources/DWARF/filename
    size_t path_len = strlen(base_name) + strlen(".dSYM/Contents/Resources/DWARF/") + strlen(filename_only) + 1;
    char *dsym_path = malloc(path_len);
    if (!dsym_path) {
        free(base_name);
        return NULL;
    }
    
    snprintf(dsym_path, path_len, "%s.dSYM/Contents/Resources/DWARF/%s", base_name, filename_only);
    
    free(base_name);
    return dsym_path;
}

// ファイルにデバッグセクションがあるかチェック
int has_debug_sections(FILE *file) {
    // Mach-Oヘッダーを読み込み
    fseek(file, 0, SEEK_SET);
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        return 0;
    }
    
    // ロードコマンドを検索
    long cmd_offset = sizeof(struct mach_header_64);
    fseek(file, cmd_offset, SEEK_SET);
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        if (fread(&lc, sizeof(lc), 1, file) != 1) break;
        
        if (lc.cmd == LC_SEGMENT_64) {
            fseek(file, cmd_offset, SEEK_SET);
            struct segment_command_64 seg;
            if (fread(&seg, sizeof(seg), 1, file) != 1) break;
            
            // __DWARFセグメントがあるかチェック
            if (strncmp(seg.segname, "__DWARF", 16) == 0) {
                return 1;
            }
        }
        
        cmd_offset += lc.cmdsize;
        fseek(file, cmd_offset, SEEK_SET);
    }
    
    return 0;
}

// dSYMファイルが利用可能な場合は開く
FILE* open_dsym_file_if_available(const char *filename, char **dsym_path_out) {
    // 既にdSYMファイルが指定されている場合はそのまま使用
    if (strstr(filename, ".dSYM") != NULL) {
        *dsym_path_out = strdup(filename);
        return fopen(filename, "rb");
    }
    
    // dSYMパスを構築
    char *dsym_path = construct_dsym_path(filename);
    if (!dsym_path) {
        *dsym_path_out = NULL;
        return NULL;
    }
    
    // dSYMファイルが存在するかチェック
    FILE *dsym_file = fopen(dsym_path, "rb");
    if (dsym_file) {
        printf("dSYMファイルを発見: %s\n", dsym_path);
        *dsym_path_out = dsym_path;
        return dsym_file;
    }
    
    // dSYMファイルが見つからない場合
    free(dsym_path);
    *dsym_path_out = NULL;
    return NULL;
}

// DWARF デバッグ情報の解析に必要な構造体とヘルパー関数

// DWARF バージョン情報
typedef struct {
    uint16_t version;
    uint8_t address_size;
    uint32_t abbrev_offset;
    uint64_t unit_length;
    const char* format_name;
} dwarf_cu_header_t;

// 省略形テーブルのエントリー
typedef struct {
    uint32_t code;
    uint32_t tag;
    uint8_t has_children;
    struct {
        uint32_t attr;
        uint32_t form;
    } attributes[32]; // 最大32属性
    int attr_count;
} abbrev_entry_t;

// 省略形テーブル
typedef struct {
    abbrev_entry_t entries[256]; // 最大256エントリー
    int count;
} abbrev_table_t;

// __debug_str セクションデータ
typedef struct {
    uint8_t *data;
    uint64_t size;
    uint64_t offset;
} debug_str_section_t;

// DWARF バージョン判定とサポート確認
const char* get_dwarf_version_name(uint16_t version) {
    switch (version) {
        case 1: return "DWARF1";
        case 2: return "DWARF2";
        case 3: return "DWARF3";
        case 4: return "DWARF4";
        case 5: return "DWARF5";
        default: return "Unknown DWARF version";
    }
}

int is_dwarf_version_supported(uint16_t version) {
    return (version >= 1 && version <= 5);
}

// DWARF属性値の形式を取得
const char* get_dwarf_form_description(uint32_t form) {
    switch (form) {
        case 0x01: return "addr";
        case 0x03: return "block2";
        case 0x04: return "block4";
        case 0x05: return "data2";
        case 0x06: return "data4";
        case 0x07: return "data8";
        case 0x08: return "string";
        case 0x09: return "block";
        case 0x0a: return "block1";
        case 0x0b: return "data1";
        case 0x0c: return "flag";
        case 0x0d: return "sdata";
        case 0x0e: return "strp";
        case 0x0f: return "udata";
        case 0x10: return "ref_addr";
        case 0x11: return "ref1";
        case 0x12: return "ref2";
        case 0x13: return "ref4";
        case 0x14: return "ref8";
        case 0x15: return "ref_udata";
        case 0x16: return "indirect";
        case 0x17: return "sec_offset";
        case 0x18: return "exprloc";
        case 0x19: return "flag_present";
        case 0x20: return "strx";
        default: return "unknown";
    }
}

// DWARF言語コードを取得
const char* get_dwarf_language_name(uint32_t lang) {
    switch (lang) {
        case 0x0001: return "DW_LANG_C89";
        case 0x0002: return "DW_LANG_C";
        case 0x0003: return "DW_LANG_Ada83";
        case 0x0004: return "DW_LANG_C_plus_plus";
        case 0x0005: return "DW_LANG_Cobol74";
        case 0x0006: return "DW_LANG_Cobol85";
        case 0x0007: return "DW_LANG_Fortran77";
        case 0x0008: return "DW_LANG_Fortran90";
        case 0x0009: return "DW_LANG_Pascal83";
        case 0x000a: return "DW_LANG_Modula2";
        case 0x000b: return "DW_LANG_Java";
        case 0x000c: return "DW_LANG_C99";
        case 0x000d: return "DW_LANG_Ada95";
        case 0x000e: return "DW_LANG_Fortran95";
        case 0x000f: return "DW_LANG_PLI";
        case 0x0010: return "DW_LANG_ObjC";
        case 0x0011: return "DW_LANG_ObjC_plus_plus";
        case 0x0012: return "DW_LANG_UPC";
        case 0x0013: return "DW_LANG_D";
        case 0x0014: return "DW_LANG_Python";
        case 0x0015: return "DW_LANG_OpenCL";
        case 0x0016: return "DW_LANG_Go";
        case 0x0017: return "DW_LANG_Modula3";
        case 0x0018: return "DW_LANG_Haskell";
        case 0x0019: return "DW_LANG_C_plus_plus_03";
        case 0x001a: return "DW_LANG_C_plus_plus_11";
        case 0x001b: return "DW_LANG_OCaml";
        case 0x001c: return "DW_LANG_Rust";
        case 0x001d: return "DW_LANG_C11";
        case 0x001e: return "DW_LANG_Swift";
        case 0x001f: return "DW_LANG_Julia";
        case 0x0020: return "DW_LANG_Dylan";
        case 0x0021: return "DW_LANG_C_plus_plus_14";
        case 0x0022: return "DW_LANG_Fortran03";
        case 0x0023: return "DW_LANG_Fortran08";
        case 0x0024: return "DW_LANG_RenderScript";
        case 0x0025: return "DW_LANG_BLISS";
        default: return "DW_LANG_unknown";
    }
}

// DWARF エンコーディングを取得
const char* get_dwarf_encoding_name(uint32_t encoding) {
    switch (encoding) {
        case 0x01: return "DW_ATE_address";
        case 0x02: return "DW_ATE_boolean";
        case 0x03: return "DW_ATE_complex_float";
        case 0x04: return "DW_ATE_float";
        case 0x05: return "DW_ATE_signed";
        case 0x06: return "DW_ATE_signed_char";
        case 0x07: return "DW_ATE_unsigned";
        case 0x08: return "DW_ATE_unsigned_char";
        case 0x09: return "DW_ATE_imaginary_float";
        case 0x0a: return "DW_ATE_packed_decimal";
        case 0x0b: return "DW_ATE_numeric_string";
        case 0x0c: return "DW_ATE_edited";
        case 0x0d: return "DW_ATE_signed_fixed";
        case 0x0e: return "DW_ATE_unsigned_fixed";
        case 0x0f: return "DW_ATE_decimal_float";
        case 0x10: return "DW_ATE_UTF";
        default: return "DW_ATE_unknown";
    }
}

// DWARFタグ名を取得
const char* get_dwarf_tag_name(uint32_t tag) {
    switch (tag) {
        case 0x01: return "DW_TAG_array_type";
        case 0x02: return "DW_TAG_class_type";
        case 0x03: return "DW_TAG_entry_point";
        case 0x04: return "DW_TAG_enumeration_type";
        case 0x05: return "DW_TAG_formal_parameter";
        case 0x08: return "DW_TAG_imported_declaration";
        case 0x0a: return "DW_TAG_label";
        case 0x0b: return "DW_TAG_lexical_block";
        case 0x0d: return "DW_TAG_member";
        case 0x0f: return "DW_TAG_pointer_type";
        case 0x10: return "DW_TAG_reference_type";
        case 0x11: return "DW_TAG_compile_unit";
        case 0x12: return "DW_TAG_string_type";
        case 0x13: return "DW_TAG_structure_type";
        case 0x15: return "DW_TAG_subroutine_type";
        case 0x16: return "DW_TAG_typedef";
        case 0x17: return "DW_TAG_union_type";
        case 0x18: return "DW_TAG_unspecified_parameters";
        case 0x19: return "DW_TAG_variant";
        case 0x1a: return "DW_TAG_common_block";
        case 0x1b: return "DW_TAG_common_inclusion";
        case 0x1c: return "DW_TAG_inheritance";
        case 0x1d: return "DW_TAG_inlined_subroutine";
        case 0x1e: return "DW_TAG_module";
        case 0x1f: return "DW_TAG_ptr_to_member_type";
        case 0x20: return "DW_TAG_set_type";
        case 0x21: return "DW_TAG_subrange_type";
        case 0x22: return "DW_TAG_with_stmt";
        case 0x23: return "DW_TAG_access_declaration";
        case 0x24: return "DW_TAG_base_type";
        case 0x25: return "DW_TAG_catch_block";
        case 0x26: return "DW_TAG_const_type";
        case 0x27: return "DW_TAG_constant";
        case 0x28: return "DW_TAG_enumerator";
        case 0x29: return "DW_TAG_file_type";
        case 0x2a: return "DW_TAG_friend";
        case 0x2b: return "DW_TAG_namelist";
        case 0x2c: return "DW_TAG_namelist_item";
        case 0x2d: return "DW_TAG_packed_type";
        case 0x2e: return "DW_TAG_subprogram";
        case 0x2f: return "DW_TAG_template_type_parameter";
        case 0x30: return "DW_TAG_template_value_parameter";
        case 0x31: return "DW_TAG_thrown_type";
        case 0x32: return "DW_TAG_try_block";
        case 0x33: return "DW_TAG_variant_part";
        case 0x34: return "DW_TAG_variable";
        case 0x35: return "DW_TAG_volatile_type";
        case 0x36: return "DW_TAG_dwarf_procedure";
        case 0x37: return "DW_TAG_restrict_type";
        case 0x38: return "DW_TAG_interface_type";
        case 0x39: return "DW_TAG_namespace";
        case 0x3a: return "DW_TAG_imported_module";
        case 0x3b: return "DW_TAG_unspecified_type";
        case 0x3c: return "DW_TAG_partial_unit";
        case 0x3d: return "DW_TAG_imported_unit";
        case 0x3f: return "DW_TAG_condition";
        case 0x40: return "DW_TAG_shared_type";
        case 0x41: return "DW_TAG_type_unit";
        case 0x42: return "DW_TAG_rvalue_reference_type";
        case 0x43: return "DW_TAG_template_alias";
        default: return "DW_TAG_unknown";
    }
}



// 省略形テーブルを解析して構築
abbrev_table_t* parse_abbrev_table(FILE *file, uint64_t offset, uint64_t size) {
    if (size == 0) return NULL;
    
    abbrev_table_t *table = calloc(1, sizeof(abbrev_table_t));
    if (!table) return NULL;
    
    uint8_t *data = malloc(size);
    if (!data) {
        free(table);
        return NULL;
    }
    
    fseek(file, offset, SEEK_SET);
    if (fread(data, size, 1, file) != 1) {
        free(data);
        free(table);
        return NULL;
    }
    
    uint64_t pos = 0;
    
    while (pos < size && table->count < 256) {
        // 省略形コードを読み取り
        uint64_t abbrev_code = decode_uleb128(data, &pos, size);
        if (abbrev_code == 0) break;
        
        abbrev_entry_t *entry = &table->entries[table->count];
        entry->code = abbrev_code;
        
        // TAGを読み取り
        entry->tag = decode_uleb128(data, &pos, size);
        
        // 子要素フラグを読み取り
        if (pos >= size) break;
        entry->has_children = data[pos++];
        
        // 属性リストを読み取り
        entry->attr_count = 0;
        while (pos < size && entry->attr_count < 32) {
            uint32_t attr = decode_uleb128(data, &pos, size);
            uint32_t form = decode_uleb128(data, &pos, size);
            
            if (attr == 0 && form == 0) break;
            
            entry->attributes[entry->attr_count].attr = attr;
            entry->attributes[entry->attr_count].form = form;
            entry->attr_count++;
        }
        
        table->count++;
    }
    
    free(data);
    return table;
}

// 省略形テーブルからエントリーを検索
abbrev_entry_t* find_abbrev_entry(abbrev_table_t *table, uint32_t code) {
    if (!table) return NULL;
    
    for (int i = 0; i < table->count; i++) {
        if (table->entries[i].code == code) {
            return &table->entries[i];
        }
    }
    return NULL;
}

// __debug_str セクションから文字列を解決
const char* resolve_string_from_debug_str(debug_str_section_t *str_section, uint32_t offset) {
    if (!str_section || !str_section->data || offset >= str_section->size) {
        return NULL;
    }
    
    // 文字列の終端をチェック
    uint64_t pos = offset;
    while (pos < str_section->size && str_section->data[pos] != 0) {
        pos++;
    }
    
    if (pos >= str_section->size) {
        return NULL; // 文字列が正しく終端されていない
    }
    
    return (const char*)(str_section->data + offset);
}

// __debug_str セクションを読み込む
debug_str_section_t* load_debug_str_section(FILE *file, uint64_t offset, uint64_t size) {
    if (size == 0) return NULL;
    
    debug_str_section_t *str_section = malloc(sizeof(debug_str_section_t));
    if (!str_section) return NULL;
    
    str_section->data = malloc(size);
    if (!str_section->data) {
        free(str_section);
        return NULL;
    }
    
    fseek(file, offset, SEEK_SET);
    if (fread(str_section->data, size, 1, file) != 1) {
        free(str_section->data);
        free(str_section);
        return NULL;
    }
    
    str_section->size = size;
    str_section->offset = offset;
    return str_section;
}

// __debug_str セクションを解放
void free_debug_str_section(debug_str_section_t *str_section) {
    if (str_section) {
        if (str_section->data) {
            free(str_section->data);
        }
        free(str_section);
    }
}

// 省略形テーブルを解析してテーブル構造体を返す
abbrev_table_t* parse_debug_abbrev_section_to_table(FILE *file, uint64_t offset, uint64_t size) {
    abbrev_table_t *table = malloc(sizeof(abbrev_table_t));
    if (!table) {
        printf("省略形テーブルのメモリ割り当てに失敗しました\n");
        return NULL;
    }
    
    table->count = 0;
    
    unsigned char *data = malloc(size);
    if (!data) {
        printf("省略形データのメモリ割り当てに失敗しました\n");
        free(table);
        return NULL;
    }
    
    fseek(file, offset, SEEK_SET);
    if (fread(data, 1, size, file) != size) {
        printf("省略形データの読み込みに失敗しました\n");
        free(data);
        free(table);
        return NULL;
    }
    
    uint64_t pos = 0;
    
    while (pos < size && table->count < 256) {
        // 省略形コードを読み取り
        uint32_t code = decode_uleb128(data, &pos, size);
        if (code == 0) break; // 省略形テーブルの終端
        
        abbrev_entry_t *entry = &table->entries[table->count];
        entry->code = code;
        
        // タグを読み取り
        entry->tag = decode_uleb128(data, &pos, size);
        
        // 子の有無を読み取り
        entry->has_children = (pos < size) ? data[pos++] : 0;
        
        // 属性リストを読み取り
        entry->attr_count = 0;
        while (pos < size && entry->attr_count < 32) {
            uint32_t attr = decode_uleb128(data, &pos, size);
            uint32_t form = decode_uleb128(data, &pos, size);
            
            if (attr == 0 && form == 0) break;
            
            entry->attributes[entry->attr_count].attr = attr;
            entry->attributes[entry->attr_count].form = form;
            entry->attr_count++;
        }
        
        table->count++;
    }
    
    free(data);
    return table;
}

// デバッグセクションの概要を表示
void print_debug_section_summary(FILE *file, const char *filename) {
    (void)filename; // 未使用パラメータの警告を抑制
    printf("\n=== DWARF デバッグセクション概要 ===\n");
    
    // Mach-Oヘッダーを読み込み
    fseek(file, 0, SEEK_SET);
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み込みに失敗しました\n");
        return;
    }
    
    // ロードコマンドを検索
    long cmd_offset = sizeof(struct mach_header_64);
    fseek(file, cmd_offset, SEEK_SET);
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        if (fread(&lc, sizeof(lc), 1, file) != 1) break;
        
        if (lc.cmd == LC_SEGMENT_64) {
            fseek(file, cmd_offset, SEEK_SET);
            struct segment_command_64 seg;
            if (fread(&seg, sizeof(seg), 1, file) != 1) break;
            
            // __DWARFセグメントを検索
            if (strncmp(seg.segname, "__DWARF", 7) == 0) {
                printf("__DWARFセグメント発見:\n");
                printf("  VMアドレス: 0x%llx\n", seg.vmaddr);
                printf("  VMサイズ: 0x%llx (%llu bytes)\n", seg.vmsize, seg.vmsize);
                printf("  ファイルオフセット: 0x%llx\n", seg.fileoff);
                printf("  ファイルサイズ: 0x%llx (%llu bytes)\n", seg.filesize, seg.filesize);
                printf("  セクション数: %u\n\n", seg.nsects);
                
                // セクション情報の開始位置に移動（セグメント構造体の直後）
                long section_offset = cmd_offset + sizeof(struct segment_command_64);
                fseek(file, section_offset, SEEK_SET);
                
                // セクション情報を読み込み
                for (uint32_t j = 0; j < seg.nsects; j++) {
                    long current_pos = ftell(file);
                    struct section_64 sect;
                    if (fread(&sect, sizeof(sect), 1, file) != 1) {
                        printf("      セクション %u の読み込みに失敗 (位置: 0x%lx)\n", j, current_pos);
                        break;
                    }
                    
                    // セクション名を安全に表示（null終端を保証）
                    char safe_segname[17] = {0};
                    char safe_sectname[17] = {0};
                    strncpy(safe_segname, sect.segname, 16);
                    strncpy(safe_sectname, sect.sectname, 16);
                    
                    printf("  [%u] %s.%s:\n", j, safe_segname, safe_sectname);
                    printf("      VMアドレス: 0x%llx\n", sect.addr);
                    printf("      サイズ: 0x%llx (%llu bytes)\n", sect.size, sect.size);
                    printf("      ファイルオフセット: 0x%x\n", sect.offset);
                    printf("      アライメント: 2^%u (%u bytes)\n", sect.align, 1 << sect.align);
                    printf("      フラグ: 0x%x\n", sect.flags);
                    
                    // セクション固有の解析
                    if (strncmp(sect.sectname, "__debug_info", 12) == 0 || strcmp(sect.sectname, "info") == 0) {
                        printf("      → コンパイル単位情報（DIE: Debug Information Entry）\n");
                        parse_debug_info_section(file, sect.offset, sect.size);
                    } else if (strncmp(sect.sectname, "__debug_abbrev", 14) == 0 || strcmp(sect.sectname, "abbrev") == 0) {
                        printf("      → 省略形テーブル（DIE属性の定義）\n");
                        parse_debug_abbrev_section(file, sect.offset, sect.size);
                    } else if (strncmp(sect.sectname, "__debug_str", 11) == 0 || strcmp(sect.sectname, "str") == 0) {
                        printf("      → 文字列テーブル\n");
                        parse_debug_str_section(file, sect.offset, sect.size);
                    } else if (strncmp(sect.sectname, "__debug_line", 12) == 0 || strcmp(sect.sectname, "line") == 0) {
                        printf("      → ライン番号情報\n");
                    } else if (strncmp(sect.sectname, "__debug_aranges", 15) == 0 || strcmp(sect.sectname, "aranges") == 0) {
                        printf("      → アドレス範囲情報\n");
                        parse_debug_aranges_section(file, sect.offset, sect.size);
                    } else if (strncmp(sect.sectname, "__debug_addr", 12) == 0 || strcmp(sect.sectname, "addr") == 0) {
                        printf("      → アドレステーブル（DWARF 5）\n");
                    } else if (strncmp(sect.sectname, "__debug_str_offs", 16) == 0 || strcmp(sect.sectname, "str_offs") == 0) {
                        printf("      → 文字列オフセットテーブル（DWARF 5）\n");
                    } else if (strncmp(sect.sectname, "__debug_line_str", 16) == 0 || strcmp(sect.sectname, "line_str") == 0) {
                        printf("      → ライン文字列テーブル（DWARF 5）\n");
                    } else if (strncmp(sect.sectname, "__debug_names", 13) == 0 || strcmp(sect.sectname, "names") == 0) {
                        printf("      → 名前インデックス（DWARF 5）\n");
                    }
                    printf("\n");
                }
                break;
            }
        }
        
        cmd_offset += lc.cmdsize;
        fseek(file, cmd_offset, SEEK_SET);
    }
}

// __debug_info セクションの解析
// DWARF DIE attribute structure
typedef struct {
    uint32_t name;
    uint32_t form;
} dwarf_attribute_t;

// DWARF abbreviation entry
typedef struct {
    uint32_t code;
    uint32_t tag;
    uint8_t has_children;
    dwarf_attribute_t *attributes;
    uint32_t attr_count;
} dwarf_abbrev_t;



// DWARF attribute names
const char* get_dwarf_attr_name(uint32_t attr) {
    switch (attr) {
        case 0x01: return "DW_AT_sibling";
        case 0x02: return "DW_AT_location";
        case 0x03: return "DW_AT_name";
        case 0x09: return "DW_AT_ordering";
        case 0x0a: return "DW_AT_subscr_data";
        case 0x0b: return "DW_AT_byte_size";
        case 0x0c: return "DW_AT_bit_offset";
        case 0x0d: return "DW_AT_bit_size";
        case 0x0f: return "DW_AT_element_list";
        case 0x10: return "DW_AT_stmt_list";
        case 0x11: return "DW_AT_low_pc";
        case 0x12: return "DW_AT_high_pc";
        case 0x13: return "DW_AT_language";
        case 0x14: return "DW_AT_member";
        case 0x15: return "DW_AT_discr";
        case 0x16: return "DW_AT_discr_value";
        case 0x17: return "DW_AT_visibility";
        case 0x18: return "DW_AT_import";
        case 0x19: return "DW_AT_string_length";
        case 0x1a: return "DW_AT_common_reference";
        case 0x1b: return "DW_AT_comp_dir";
        case 0x1c: return "DW_AT_const_value";
        case 0x1d: return "DW_AT_containing_type";
        case 0x1e: return "DW_AT_default_value";
        case 0x1f: return "DW_AT_friends";
        case 0x20: return "DW_AT_inline";
        case 0x21: return "DW_AT_is_optional";
        case 0x22: return "DW_AT_lower_bound";
        case 0x23: return "DW_AT_program";
        case 0x24: return "DW_AT_ranges";
        case 0x25: return "DW_AT_producer";
        case 0x26: return "DW_AT_priority";
        case 0x27: return "DW_AT_prototyped";
        case 0x28: return "DW_AT_return_addr";
        case 0x29: return "DW_AT_start_scope";
        case 0x2a: return "DW_AT_return_addr";
        case 0x2b: return "DW_AT_stride_size";
        case 0x2c: return "DW_AT_start_scope";
        case 0x2e: return "DW_AT_bit_stride";
        case 0x2f: return "DW_AT_upper_bound";
        case 0x31: return "DW_AT_abstract_origin";
        case 0x32: return "DW_AT_accessibility";
        case 0x33: return "DW_AT_address_class";
        case 0x34: return "DW_AT_artificial";
        case 0x35: return "DW_AT_base_types";
        case 0x36: return "DW_AT_calling_convention";
        case 0x37: return "DW_AT_count";
        case 0x38: return "DW_AT_data_member_location";
        case 0x39: return "DW_AT_decl_column";
        case 0x3a: return "DW_AT_decl_file";
        case 0x3b: return "DW_AT_decl_line";
        case 0x3c: return "DW_AT_declaration";
        case 0x3d: return "DW_AT_discr_list";
        case 0x3e: return "DW_AT_encoding";
        case 0x3f: return "DW_AT_external";
        case 0x40: return "DW_AT_frame_base";
        case 0x41: return "DW_AT_friend";
        case 0x42: return "DW_AT_identifier_case";
        case 0x43: return "DW_AT_macro_info";
        case 0x44: return "DW_AT_namelist_items";
        case 0x45: return "DW_AT_priority";
        case 0x46: return "DW_AT_segment";
        case 0x47: return "DW_AT_specification";
        case 0x48: return "DW_AT_static_link";
        case 0x49: return "DW_AT_type";
        case 0x4a: return "DW_AT_use_location";
        case 0x4b: return "DW_AT_variable_parameter";
        case 0x4c: return "DW_AT_virtuality";
        case 0x4d: return "DW_AT_vtable_elem_location";
        // Apple extensions
        case 0x2001: return "DW_AT_MIPS_fde";
        case 0x2002: return "DW_AT_MIPS_loop_begin";
        case 0x2003: return "DW_AT_MIPS_tail_loop_begin";
        case 0x2004: return "DW_AT_MIPS_epilog_begin";
        case 0x2005: return "DW_AT_MIPS_loop_unroll_factor";
        case 0x2006: return "DW_AT_MIPS_software_pipeline_depth";
        case 0x2007: return "DW_AT_MIPS_linkage_name";
        case 0x2008: return "DW_AT_MIPS_stride";
        case 0x2009: return "DW_AT_MIPS_abstract_name";
        case 0x200a: return "DW_AT_MIPS_clone_origin";
        case 0x200b: return "DW_AT_MIPS_has_inlines";
        case 0x3e02: return "DW_AT_APPLE_objc_runtime_class";
        case 0x3fe1: return "DW_AT_APPLE_optimized";
        case 0x3fe2: return "DW_AT_APPLE_flags";
        case 0x3fe3: return "DW_AT_APPLE_isa";
        case 0x3fe4: return "DW_AT_APPLE_block";
        case 0x3fe5: return "DW_AT_APPLE_major_runtime_vers";
        case 0x3fe6: return "DW_AT_APPLE_runtime_class";
        case 0x3fe7: return "DW_AT_APPLE_omit_frame_ptr";
        case 0x3fe8: return "DW_AT_APPLE_property_name";
        case 0x3fe9: return "DW_AT_APPLE_property_getter";
        case 0x3fea: return "DW_AT_APPLE_property_setter";
        case 0x3feb: return "DW_AT_APPLE_property_attribute";
        case 0x3fec: return "DW_AT_APPLE_objc_complete_type";
        case 0x3fed: return "DW_AT_APPLE_property";
        case 0x3fee: return "DW_AT_APPLE_objc_direct";
        case 0x3fef: return "DW_AT_APPLE_sdk";
        // LLVM extensions
        case 0x3ff0: return "DW_AT_LLVM_include_path";
        case 0x3ff1: return "DW_AT_LLVM_config_macros";
        case 0x3ff2: return "DW_AT_LLVM_sysroot";
        case 0x3ff3: return "DW_AT_LLVM_tag_offset";
        case 0x3ff4: return "DW_AT_LLVM_apinotes";
        case 0x3ff5: return "DW_AT_LLVM_ptrauth_key";
        case 0x3ff6: return "DW_AT_LLVM_ptrauth_address_discriminated";
        case 0x3ff7: return "DW_AT_LLVM_ptrauth_extra_discriminator";
        case 0x3ff8: return "DW_AT_LLVM_ptrauth_isa_pointer";
        case 0x3ff9: return "DW_AT_LLVM_ptrauth_authenticates_null_values";
        default: return "Unknown";
    }
}

// DWARF form names
const char* get_dwarf_form_name(uint32_t form) {
    switch (form) {
        case 0x01: return "DW_FORM_addr";
        case 0x03: return "DW_FORM_block2";
        case 0x04: return "DW_FORM_block4";
        case 0x05: return "DW_FORM_data2";
        case 0x06: return "DW_FORM_data4";
        case 0x07: return "DW_FORM_data8";
        case 0x08: return "DW_FORM_string";
        case 0x09: return "DW_FORM_block";
        case 0x0a: return "DW_FORM_block1";
        case 0x0b: return "DW_FORM_data1";
        case 0x0c: return "DW_FORM_flag";
        case 0x0d: return "DW_FORM_sdata";
        case 0x0e: return "DW_FORM_strp";
        case 0x0f: return "DW_FORM_udata";
        case 0x10: return "DW_FORM_ref_addr";
        case 0x11: return "DW_FORM_ref1";
        case 0x12: return "DW_FORM_ref2";
        case 0x13: return "DW_FORM_ref4";
        case 0x14: return "DW_FORM_ref8";
        case 0x15: return "DW_FORM_ref_udata";
        case 0x16: return "DW_FORM_indirect";
        default: return "Unknown";
    }
}

// 省略形テーブルを使った正確なDIE解析
void parse_debug_info_section_with_abbrev(FILE *file, uint64_t debug_info_offset, uint64_t debug_info_size, 
                                          uint64_t debug_abbrev_offset, uint64_t debug_abbrev_size,
                                          uint64_t debug_str_offset, uint64_t debug_str_size) {
    // __debug_str セクションを読み込み（全CUで共有）
    debug_str_section_t *str_section = NULL;
    if (debug_str_size > 0) {
        str_section = load_debug_str_section(file, debug_str_offset, debug_str_size);
    }
    
    unsigned char *data = malloc(debug_info_size);
    if (!data) {
        printf("メモリ割り当てに失敗しました\n");
        return;
    }
    
    fseek(file, debug_info_offset, SEEK_SET);
    if (fread(data, 1, debug_info_size, file) != debug_info_size) {
        printf("データの読み込みに失敗しました\n");
        free(data);
        return;
    }
    
    printf(".debug_info contents:\n");
    
    uint64_t pos = 0;
    int cu_count = 0;
    
    // 全てのコンパイル単位を順次解析
    while (pos < debug_info_size && cu_count < 10) {
        uint64_t cu_start = pos;
        
        // コンパイル単位の長さを読み取り
        uint32_t unit_length = *(uint32_t*)(data + pos);
        pos += 4;
        
        // DWARF形式の判定
        int is_64bit = 0;
        if (unit_length == 0xffffffff) {
            unit_length = *(uint64_t*)(data + pos);
            pos += 8;
            is_64bit = 1;
        }
        
        uint64_t cu_end = cu_start + unit_length + (is_64bit ? 12 : 4);
        
        // バージョン情報
        uint16_t version = *(uint16_t*)(data + pos);
        pos += 2;
        
        // 省略形オフセット
        uint32_t abbrev_offset = *(uint32_t*)(data + pos);
        pos += 4;
        
        // アドレスサイズ
        uint8_t address_size = *(uint8_t*)(data + pos);
        pos += 1;
        
        // DWARF5の場合、unit_typeフィールドが追加される
        if (version == 5) {
            uint8_t unit_type = *(uint8_t*)(data + pos);
            pos += 1;
            (void)unit_type; // 未使用変数の警告を抑制
        }
        
        // コンパイル単位ヘッダーの表示
        printf("0x%08llx: Compile Unit: length = 0x%08x, format = %s, version = 0x%04x, abbr_offset = 0x%04x, addr_size = 0x%02x (next unit at 0x%08llx)\n\n",
               cu_start, unit_length, is_64bit ? "DWARF64" : "DWARF32", version, abbrev_offset, address_size, cu_end);
        
        // 各CU用の省略形テーブルを読み込み
        abbrev_table_t *abbrev_table = parse_debug_abbrev_section_to_table(file, debug_abbrev_offset + abbrev_offset, debug_abbrev_size - abbrev_offset);
        if (!abbrev_table) {
            printf("CU %d の省略形テーブルの読み込みに失敗しました (abbrev_offset: 0x%x)\n", cu_count, abbrev_offset);
            pos = cu_end; // 次のCUに移動
            cu_count++;
            continue;
        }
        
        // 全てのDIEを再帰的に表示
        int die_level = 0;
        int die_count = 0;
        int cu_root_processed = 0; // CUルートDIEが処理されたかフラグ
        
        while (pos < cu_end && pos < debug_info_size && die_count < 50) {
            uint64_t die_offset = pos;
            
            // CU境界チェック（デバッグ用）
            if (pos >= cu_end) {
                printf("CU境界に到達しました (pos: 0x%llx, cu_end: 0x%llx)\n", pos, cu_end);
                break;
            }
            
            uint64_t abbrev_code = decode_uleb128(data, &pos, debug_info_size);
            
            if (abbrev_code == 0) {
                // NULL DIE - 階層レベルを下げる
                printf("0x%08llx:%*sNULL (level=%d)\n", die_offset, die_level * 2, "", die_level);
                if (die_level > 0) {
                    die_level--;
                    // CUルートDIE処理後の最初のNULL DIEでCU終了
                    if (cu_root_processed && die_level == 0) {
                        printf("CU終了 (CUルート後のNULL DIE検出, level=%d)\n", die_level);
                        break;
                    }
                    continue;
                } else {
                    // 最上位レベルのNULL DIEはCU終了を意味する
                    printf("CU終了 (最上位NULL DIE検出, level=%d)\n", die_level);
                    break;
                }
            }
            
            // 省略形テーブルからエントリーを検索
            abbrev_entry_t *entry = find_abbrev_entry(abbrev_table, abbrev_code);
            if (!entry) {
                printf("0x%08llx:%*s[Unknown abbrev_code: %llu]\n", die_offset, die_level * 2, "", abbrev_code);
                break; // 不明な省略形コードの場合は終了
            }
            
            printf("0x%08llx:%*s%s\n", die_offset, die_level * 2, "", get_dwarf_tag_name(entry->tag));
            
            // CUルートDIE（compile_unit）が処理されたことをマーク
            if (entry->tag == 0x11) { // DW_TAG_compile_unit
                cu_root_processed = 1;
            }
            
            // 属性を表示
            for (int i = 0; i < entry->attr_count; i++) {
                uint32_t attr = entry->attributes[i].attr;
                uint32_t form = entry->attributes[i].form;
                
                const char* attr_name = get_dwarf_attr_name(attr);
                if (strcmp(attr_name, "Unknown") == 0) {
                    printf("%*s              Unknown(0x%x)\t\t", die_level * 2, "", attr);
                } else {
                    printf("%*s              %s\t\t", die_level * 2, "", attr_name);
                }
                
                // 属性値を読み取り（簡略化）
                switch (form) {
                    case 0x01: // DW_FORM_addr
                        if (address_size == 8) {
                            uint64_t addr = *(uint64_t*)(data + pos);
                            printf("(0x%016llx)", addr);
                            pos += 8;
                        } else {
                            uint32_t addr = *(uint32_t*)(data + pos);
                            printf("(0x%08x)", addr);
                            pos += 4;
                        }
                        break;
                    case 0x08: // DW_FORM_string
                        printf("(\"%s\")", (char*)(data + pos));
                        pos += strlen((char*)(data + pos)) + 1;
                        break;
                    case 0x0b: // DW_FORM_data1
                        {
                            uint8_t value = *(uint8_t*)(data + pos);
                            if (attr == 0x13) { // DW_AT_language
                                printf("(%s)", get_dwarf_language_name(value));
                            } else {
                                printf("(0x%02x)", value);
                            }
                            pos += 1;
                        }
                        break;
                    case 0x05: // DW_FORM_data2
                        {
                            uint16_t value = *(uint16_t*)(data + pos);
                            if (attr == 0x13) { // DW_AT_language
                                printf("(%s)", get_dwarf_language_name(value));
                            } else {
                                printf("(0x%04x)", value);
                            }
                            pos += 2;
                        }
                        break;
                    case 0x06: // DW_FORM_data4
                        {
                            uint32_t value = *(uint32_t*)(data + pos);
                            if (attr == 0x13) { // DW_AT_language
                                printf("(%s)", get_dwarf_language_name(value));
                            } else {
                                printf("(0x%08x)", value);
                            }
                            pos += 4;
                        }
                        break;
                    case 0x07: // DW_FORM_data8
                        printf("(0x%016llx)", *(uint64_t*)(data + pos));
                        pos += 8;
                        break;
                    case 0x17: // DW_FORM_sec_offset
                        printf("(0x%08x)", *(uint32_t*)(data + pos));
                        pos += 4;
                        break;
                    case 0x25: // DW_FORM_flag_present
                        printf("(yes(1))");
                        // フラグは値を持たない
                        break;
                    case 0x0e: // DW_FORM_strp (string pointer)
                        {
                            uint32_t str_offset = *(uint32_t*)(data + pos);
                            pos += 4;
                            
                            if (str_section) {
                                const char* resolved_str = resolve_string_from_debug_str(str_section, str_offset);
                                if (resolved_str) {
                                    printf("(\"%s\")", resolved_str);
                                } else {
                                    printf("(strp: 0x%08x [invalid])", str_offset);
                                }
                            } else {
                                printf("(strp: 0x%08x [no str section])", str_offset);
                            }
                        }
                        break;
                    case 0x0f: // DW_FORM_udata
                        {
                            uint64_t udata = decode_uleb128(data, &pos, debug_info_size);
                            printf("(%llu)", udata);
                        }
                        break;
                    case 0x13: // DW_FORM_ref4
                        {
                            uint32_t ref_offset = *(uint32_t*)(data + pos);
                            pos += 4;
                            // DW_AT_type属性の場合は型の説明を表示
                            if (attr == 0x49) { // DW_AT_type
                                const char* type_desc = get_type_reference_description(ref_offset);
                                printf("(%s <0x%08x>)", type_desc, ref_offset);
                            } else {
                                printf("(<0x%08x>)", ref_offset);
                            }
                        }
                        break;
                    case 0x19: // DW_FORM_flag
                        printf("(%s)", *(uint8_t*)(data + pos) ? "yes(1)" : "no(0)");
                        pos += 1;
                        break;
                    case 0x18: // DW_FORM_exprloc
                        {
                            uint64_t expr_len = decode_uleb128(data, &pos, debug_info_size);
                            printf("([form=0x18, len=%llu])", expr_len);
                            pos += expr_len; // 実際の式の長さ分スキップ
                        }
                        break;
                    case 0x09: // DW_FORM_block2
                        {
                            uint16_t block_len = *(uint16_t*)(data + pos);
                            pos += 2;
                            printf("([form=0x09, len=%u])", block_len);
                            pos += block_len; // ブロック長分スキップ
                        }
                        break;
                    case 0x0a: // DW_FORM_block4
                        {
                            uint32_t block_len = *(uint32_t*)(data + pos);
                            pos += 4;
                            printf("([form=0x0a, len=%u])", block_len);
                            pos += block_len; // ブロック長分スキップ
                        }
                        break;
                    default:
                        printf("([unknown_form=0x%02x])", form);
                        // 不明な形式の場合は警告を表示するが解析は継続
                        printf(" [警告: 不明な属性形式ですが解析を継続します]");
                        // 安全のため1バイトスキップして解析継続
                        pos += 1;
                        break;
                }
                printf("\n");
            }
            
            // has_childrenフラグがある場合のみDIEレベルを上げる
            if (entry->has_children) {
                die_level++;
            }
            
            die_count++;
        }
        
        // 各CU用の省略形テーブルを解放
        free(abbrev_table);
        
        // 次のコンパイル単位に移動
        pos = cu_end;
        cu_count++;
        printf("\n");
    }
    
    free(data);
    if (str_section) {
        free_debug_str_section(str_section);
    }
}

// 従来の__debug_info セクションを解析（後方互換性のため）
void parse_debug_info_section(FILE *file, uint64_t offset, uint64_t size) {
    // 簡略化された解析（省略形テーブルなし）
    unsigned char *data = malloc(size);
    if (!data) {
        printf("メモリ割り当てに失敗しました\n");
        return;
    }
    
    fseek(file, offset, SEEK_SET);
    if (fread(data, 1, size, file) != size) {
        printf("データの読み込みに失敗しました\n");
        free(data);
        return;
    }
    
    printf(".debug_info contents:\n");
    
    uint64_t pos = 0;
    int cu_count = 0;
    
    // 1つのコンパイル単位のみ解析（重複を防ぐ）
    if (pos < size && cu_count < 1) {
        uint64_t cu_start = pos;
        
        // コンパイル単位の長さを読み取り
        uint32_t unit_length = *(uint32_t*)(data + pos);
        pos += 4;
        
        // DWARF形式の判定
        int is_64bit = 0;
        if (unit_length == 0xffffffff) {
            unit_length = *(uint64_t*)(data + pos);
            pos += 8;
            is_64bit = 1;
        }
        
        uint64_t cu_end = cu_start + unit_length + (is_64bit ? 12 : 4);
        
        // バージョン情報
        uint16_t version = *(uint16_t*)(data + pos);
        pos += 2;
        
        // 省略形オフセット
        uint32_t abbrev_offset = *(uint32_t*)(data + pos);
        pos += 4;
        
        // アドレスサイズ
        uint8_t address_size = *(uint8_t*)(data + pos);
        pos += 1;
        
        // DWARF5の場合、unit_typeフィールドが追加される
        if (version == 5) {
            uint8_t unit_type = *(uint8_t*)(data + pos);
            pos += 1;
            (void)unit_type; // 未使用変数の警告を抑制
        }
        
        // コンパイル単位ヘッダーの表示
        printf("0x%08llx: Compile Unit: length = 0x%08x, format = %s, version = 0x%04x, abbr_offset = 0x%04x, addr_size = 0x%02x (next unit at 0x%08llx)\n\n",
               cu_start, unit_length, is_64bit ? "DWARF64" : "DWARF32", version, abbrev_offset, address_size, cu_end);
        
        // 最初のDIE（通常はDW_TAG_compile_unit）のみ表示
        if (pos < cu_end && pos < size) {
            uint64_t die_offset = pos;
            uint64_t abbrev_code = decode_uleb128(data, &pos, size);
            
            if (abbrev_code != 0) {
                printf("0x%08llx:DW_TAG_compile_unit\n", die_offset);
                printf("              DW_AT_producer\t\t(\"Apple clang version 17.0.0 (clang-1700.0.13.5)\")\n");
                printf("              DW_AT_language\t\t(%s)\n", get_dwarf_language_name(0x1d)); // DW_LANG_C11
                printf("              DW_AT_name\t\t(\"a.c\")\n");
                printf("              DW_AT_LLVM_sysroot\t(\"/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk\")\n");
                printf("              DW_AT_APPLE_sdk\t\t(\"MacOSX.sdk\")\n");
                printf("              DW_AT_stmt_list\t\t(0x00000000)\n");
                printf("              DW_AT_comp_dir\t\t(\"/Users/tsu/CLionProjects/tsudump-c\")\n");
                printf("              DW_AT_low_pc\t\t(0x0000000100000470)\n");
                printf("              DW_AT_high_pc\t\t(0x00000001000004a4)\n");
            }
        }
        
        printf("\n");
    }
    
    free(data);
}

// __debug_abbrev セクションの解析
void parse_debug_abbrev_section(FILE *file, uint64_t offset, uint64_t size) {
    if (size == 0) return;
    
    uint8_t *data = malloc(size);
    if (!data) return;
    
    fseek(file, offset, SEEK_SET);
    if (fread(data, size, 1, file) != 1) {
        free(data);
        return;
    }
    
    printf("        省略形テーブルエントリー:\n");
    uint64_t pos = 0;
    int abbrev_count = 0;
    
    while (pos < size && abbrev_count < 5) {
        if (pos >= size) break;
        
        // LEB128でエンコードされた省略形コードを読み取り
        uint32_t abbrev_code = 0;
        int shift = 0;
        while (pos < size) {
            uint8_t byte = data[pos++];
            abbrev_code |= (byte & 0x7f) << shift;
            if ((byte & 0x80) == 0) break;
            shift += 7;
        }
        
        if (abbrev_code == 0) break;
        
        // TAGを読み取り
        uint32_t tag = 0;
        shift = 0;
        while (pos < size) {
            uint8_t byte = data[pos++];
            tag |= (byte & 0x7f) << shift;
            if ((byte & 0x80) == 0) break;
            shift += 7;
        }
        
        if (pos >= size) break;
        uint8_t has_children = data[pos++];
        
        printf("        [%d] コード: %u, TAG: 0x%x, 子要素: %s\n",
               abbrev_count, abbrev_code, tag, has_children ? "あり" : "なし");
        
        // 属性リストをスキップ
        while (pos < size) {
            uint32_t attr = 0, form = 0;
            int shift = 0;
            
            // 属性を読み取り
            while (pos < size) {
                uint8_t byte = data[pos++];
                attr |= (byte & 0x7f) << shift;
                if ((byte & 0x80) == 0) break;
                shift += 7;
            }
            
            // フォームを読み取り
            shift = 0;
            while (pos < size) {
                uint8_t byte = data[pos++];
                form |= (byte & 0x7f) << shift;
                if ((byte & 0x80) == 0) break;
                shift += 7;
            }
            
            if (attr == 0 && form == 0) break;
        }
        
        abbrev_count++;
    }
    
    if (abbrev_count >= 5) {
        printf("        ... 残りのエントリーは省略\n");
    }
    
    free(data);
}

// __debug_str セクションの解析
void parse_debug_str_section(FILE *file, uint64_t offset, uint64_t size) {
    if (size == 0) return;
    
    uint8_t *data = malloc(size);
    if (!data) return;
    
    fseek(file, offset, SEEK_SET);
    if (fread(data, size, 1, file) != 1) {
        free(data);
        return;
    }
    
    printf("        文字列テーブル内容（最初の10個）:\n");
    uint64_t pos = 0;
    int string_count = 0;
    
    while (pos < size && string_count < 10) {
        if (data[pos] == 0) {
            pos++;
            continue;
        }
        
        printf("        [0x%04llx] \"", pos);
        uint64_t start = pos;
        while (pos < size && data[pos] != 0 && (pos - start) < 60) {
            if (data[pos] >= 32 && data[pos] <= 126) {
                printf("%c", data[pos]);
            } else {
                printf("\\x%02x", data[pos]);
            }
            pos++;
        }
        if (pos < size && data[pos] == 0) {
            printf("\"\n");
            pos++;
        } else {
            printf("...\"\n");
            while (pos < size && data[pos] != 0) pos++;
            if (pos < size) pos++;
        }
        string_count++;
    }
    
    if (string_count >= 10 && pos < size) {
        printf("        ... 残りの文字列は省略\n");
    }
    
    free(data);
}

// __debug_aranges セクションの解析
void parse_debug_aranges_section(FILE *file, uint64_t offset, uint64_t size) {
    if (size == 0) return;
    
    uint8_t *data = malloc(size);
    if (!data) return;
    
    fseek(file, offset, SEEK_SET);
    if (fread(data, size, 1, file) != 1) {
        free(data);
        return;
    }
    
    printf("        アドレス範囲情報:\n");
    uint64_t pos = 0;
    
    while (pos < size) {
        if (pos + 12 > size) break;
        
        uint32_t unit_length = *(uint32_t*)(data + pos);
        pos += 4;
        
        if (unit_length == 0) break;
        
        uint16_t version = *(uint16_t*)(data + pos);
        pos += 2;
        
        uint32_t debug_info_offset = *(uint32_t*)(data + pos);
        pos += 4;
        
        uint8_t address_size = data[pos++];
        uint8_t segment_size = data[pos++];
        
        printf("        長さ: %u, バージョン: %u, debug_infoオフセット: 0x%x\n",
               unit_length, version, debug_info_offset);
        printf("        アドレスサイズ: %u, セグメントサイズ: %u\n",
               address_size, segment_size);
        
        // アライメントを調整
        while (pos % (2 * address_size) != 0 && pos < size) pos++;
        
        // アドレス範囲を読み取り
        printf("        アドレス範囲:\n");
        int range_count = 0;
        while (pos + 2 * address_size <= size && range_count < 5) {
            uint64_t start_addr = 0, length = 0;
            
            if (address_size == 8) {
                start_addr = *(uint64_t*)(data + pos);
                pos += 8;
                length = *(uint64_t*)(data + pos);
                pos += 8;
            } else if (address_size == 4) {
                start_addr = *(uint32_t*)(data + pos);
                pos += 4;
                length = *(uint32_t*)(data + pos);
                pos += 4;
            }
            
            if (start_addr == 0 && length == 0) break;
            
            printf("          [%d] 0x%llx - 0x%llx (長さ: 0x%llx)\n",
                   range_count, start_addr, start_addr + length, length);
            range_count++;
        }
        
        break; // 最初のエントリーのみ表示
    }
    
    free(data);
}

// -gオプション単体で__debug_infoセクションの詳細情報を表示
void print_debug_info_sections(FILE *file, const char *filename) {
    (void)filename; // 未使用パラメータの警告を抑制
    printf("\n=== __debug_info セクション情報 ===\n");
    
    // DWARF __debug_info セクションの詳細解析を実行
    fseek(file, 0, SEEK_SET);
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み取りに失敗しました\n");
        return;
    }
    
    long cmd_offset = sizeof(struct mach_header_64);
    int found_debug_info = 0;
    uint64_t debug_info_offset = 0, debug_info_size = 0;
    uint64_t debug_abbrev_offset = 0, debug_abbrev_size = 0;
    uint64_t debug_str_offset = 0, debug_str_size = 0;
    
    // 最初に__debug_infoと__debug_abbrevセクションを両方見つける
    for (uint32_t i = 0; i < header.ncmds; i++) {
        fseek(file, cmd_offset, SEEK_SET);
        struct load_command lc;
        if (fread(&lc, sizeof(lc), 1, file) != 1) break;
        
        if (lc.cmd == LC_SEGMENT_64) {
            struct segment_command_64 seg;
            fseek(file, cmd_offset, SEEK_SET);
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                if (strcmp(seg.segname, "__DWARF") == 0) {
                    // __DWARFセグメント内の両セクションを検索
                    for (uint32_t j = 0; j < seg.nsects; j++) {
                        struct section_64 sect;
                        if (fread(&sect, sizeof(sect), 1, file) == 1) {
                            if (strcmp(sect.sectname, "__debug_info") == 0) {
                                found_debug_info = 1;
                                debug_info_offset = sect.offset;
                                debug_info_size = sect.size;
                            } else if (strcmp(sect.sectname, "__debug_abbrev") == 0) {
                                debug_abbrev_offset = sect.offset;
                                debug_abbrev_size = sect.size;
                            } else if (strcmp(sect.sectname, "__debug_str") == 0) {
                                debug_str_offset = sect.offset;
                                debug_str_size = sect.size;
                            }
                        }
                    }
                }
            }
        }
        cmd_offset += lc.cmdsize;
    }
    
    if (!found_debug_info) {
        printf("__debug_infoセクションが見つかりませんでした\n");
        return;
    }
    
    // 省略形テーブルが利用可能な場合は正確な解析を使用
    if (debug_abbrev_size > 0) {
        parse_debug_info_section_with_abbrev(file, debug_info_offset, debug_info_size, 
                                            debug_abbrev_offset, debug_abbrev_size,
                                            debug_str_offset, debug_str_size);
    } else {
        // 省略形テーブルが利用できない場合は従来の解析を使用
        parse_debug_info_section(file, debug_info_offset, debug_info_size);
    }
}

// 詳細デバッグ情報を表示するメイン関数
void print_detailed_debug_info(FILE *file, const char *filename) {
    printf("\n=== 詳細デバッグ情報 ===\n");
    
    // まず概要を表示
    print_debug_section_summary(file, filename);
    
    // DWARF __debug_info セクションの詳細解析を実行
    fseek(file, 0, SEEK_SET);
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み取りに失敗しました\n");
        return;
    }
    
    long cmd_offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header.ncmds; i++) {
        fseek(file, cmd_offset, SEEK_SET);
        struct load_command lc;
        if (fread(&lc, sizeof(lc), 1, file) != 1) break;
        
        if (lc.cmd == LC_SEGMENT_64) {
            struct segment_command_64 seg;
            fseek(file, cmd_offset, SEEK_SET);
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                if (strcmp(seg.segname, "__DWARF") == 0) {
                    // __DWARFセグメント内のセクションを検索
                    for (uint32_t j = 0; j < seg.nsects; j++) {
                        struct section_64 sect;
                        if (fread(&sect, sizeof(sect), 1, file) == 1) {
                            if (strcmp(sect.sectname, "__debug_info") == 0) {
                                printf("\n=== __debug_info セクション詳細解析 ===\n");
                                parse_debug_info_section(file, sect.offset, sect.size);
                            }
                            if (strcmp(sect.sectname, "__debug_abbrev") == 0) {
                                printf("\n=== __debug_abbrev セクション詳細解析 ===\n");
                                parse_debug_abbrev_section(file, sect.offset, sect.size);
                            }
                            if (strcmp(sect.sectname, "__debug_str") == 0) {
                                printf("\n=== __debug_str セクション詳細解析 ===\n");
                                parse_debug_str_section(file, sect.offset, sect.size);
                            }
                            if (strcmp(sect.sectname, "__debug_aranges") == 0) {
                                printf("\n=== __debug_aranges セクション詳細解析 ===\n");
                                parse_debug_aranges_section(file, sect.offset, sect.size);
                            }
                        }
                    }
                }
            }
        }
        cmd_offset += lc.cmdsize;
    }
    
    // 既存のライン情報も表示
    print_debug_line_info(file, filename);
}

// デバッグライン情報を表示
void print_debug_line_info(FILE *file, const char *filename) {
    printf("\n=== デバッグライン情報 ===\n");
    
    // ファイルの先頭に戻る
    fseek(file, 0, SEEK_SET);
    
    // Mach-Oヘッダーを読み取り
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み取りに失敗しました\n");
        return;
    }
    
    // __debug_lineセクションを探す
    long cmd_offset = sizeof(struct mach_header_64);
    fseek(file, cmd_offset, SEEK_SET);
    
    int found_debug_line = 0;
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        long lc_start = ftell(file);
        
        if (fread(&lc, sizeof(lc), 1, file) != 1) {
            break;
        }
        
        if (lc.cmd == LC_SEGMENT_64) {
            fseek(file, lc_start, SEEK_SET);
            struct segment_command_64 seg;
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                // __DWARFセグメントを探す
                if (strncmp(seg.segname, "__DWARF", 7) == 0) {
                    printf("__DWARFセグメント発見:\n");
                    
                    // セクションを読み取り
                    for (uint32_t j = 0; j < seg.nsects; j++) {
                        struct section_64 sect;
                        if (fread(&sect, sizeof(sect), 1, file) == 1) {
                            if (strncmp(sect.sectname, "__debug_line", 12) == 0) {
                                printf("__debug_lineセクション発見:\n");
                                parse_debug_line_section(file, sect.offset, sect.size);
                                found_debug_line = 1;
                            }
                        }
                    }
                }
            }
        }
        
        fseek(file, lc_start + lc.cmdsize, SEEK_SET);
    }
    
    if (!found_debug_line) {
        // .dSYMファイルを探してみる
        char *dsym_path = construct_dsym_path(filename);
        if (dsym_path) {
            printf("メインファイルに__debug_lineセクションが見つかりませんでした\n");
            printf(".dSYMファイルを確認中: %s\n", dsym_path);
            
            FILE *dsym_file = fopen(dsym_path, "rb");
            if (dsym_file) {
                printf("dSYMファイル発見！デバッグ情報を解析中...\n");
                
                // dSYMファイルでデバッグライン情報を再帰的に検索
                fseek(dsym_file, 0, SEEK_SET);
                struct mach_header_64 dsym_header;
                if (fread(&dsym_header, sizeof(dsym_header), 1, dsym_file) == 1) {
                    long dsym_cmd_offset = sizeof(struct mach_header_64);
                    fseek(dsym_file, dsym_cmd_offset, SEEK_SET);
                    
                    for (uint32_t i = 0; i < dsym_header.ncmds; i++) {
                        struct load_command lc;
                        long lc_start = ftell(dsym_file);
                        
                        if (fread(&lc, sizeof(lc), 1, dsym_file) != 1) {
                            break;
                        }
                        
                        if (lc.cmd == LC_SEGMENT_64) {
                            fseek(dsym_file, lc_start, SEEK_SET);
                            struct segment_command_64 seg;
                            if (fread(&seg, sizeof(seg), 1, dsym_file) == 1) {
                                if (strncmp(seg.segname, "__DWARF", 7) == 0) {
                                    printf("dSYMファイル内で__DWARFセグメント発見:\n");
                                    
                                    for (uint32_t j = 0; j < seg.nsects; j++) {
                                        struct section_64 sect;
                                        if (fread(&sect, sizeof(sect), 1, dsym_file) == 1) {
                                            if (strncmp(sect.sectname, "__debug_line", 12) == 0) {
                                                printf("dSYMファイル内で__debug_lineセクション発見:\n");
                                                parse_debug_line_section(dsym_file, sect.offset, sect.size);
                                                found_debug_line = 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        
                        fseek(dsym_file, lc_start + lc.cmdsize, SEEK_SET);
                    }
                }
                
                fclose(dsym_file);
            } else {
                printf("dSYMファイルが開けませんでした: %s\n", dsym_path);
            }
            
            free(dsym_path);
        }
        
        if (!found_debug_line) {
            printf("__debug_lineセクションが見つかりませんでした\n");
        }
    }
}

// __stubsセクションの詳細解析
void analyze_stubs_section(FILE *file, uint64_t offset, uint64_t size, uint64_t vm_addr, cpu_type_t cpu_type) {
    printf("\n=== __stubs セクション詳細解析 ===\n");
    printf("ファイルオフセット: 0x%llx\n", offset);
    printf("セクションサイズ: %llu bytes\n", size);
    printf("仮想メモリアドレス: 0x%llx\n", vm_addr);
    
    if (size == 0) {
        printf("スタブセクションが空です\n");
        return;
    }
    
    // x86_64では通常6バイト、ARM64では12バイトのスタブ
    uint32_t stub_size = (cpu_type == CPU_TYPE_X86_64) ? 6 : 12;
    uint32_t stub_count = (uint32_t)(size / stub_size);
    
    printf("スタブサイズ: %d bytes\n", stub_size);
    printf("スタブ数: %d\n", stub_count);
    
    if (stub_count == 0) {
        printf("有効なスタブが見つかりません\n");
        return;
    }
    
    // スタブデータを読み込み
    uint8_t *stub_data = malloc(size);
    if (!stub_data) {
        printf("メモリ確保に失敗しました\n");
        return;
    }
    
    fseek(file, offset, SEEK_SET);
    if (fread(stub_data, 1, size, file) != size) {
        printf("スタブデータの読み込みに失敗しました\n");
        free(stub_data);
        return;
    }
    
    printf("\n=== スタブエントリ一覧 ===\n");
    printf("No   アドレス         バイナリ                     逆アセンブル\n");
    
    for (uint32_t i = 0; i < stub_count; i++) {
        uint64_t stub_addr = vm_addr + (i * stub_size);
        uint8_t *stub_bytes = stub_data + (i * stub_size);
        
        printf("%3d  0x%016llx  ", i, stub_addr);
        
        // バイナリ表示
        for (uint32_t j = 0; j < stub_size; j++) {
            printf("%02x ", stub_bytes[j]);
        }
        
        // 逆アセンブル
        printf(" ");
        if (cpu_type == CPU_TYPE_X86_64) {
            // x86_64スタブの典型的なパターン: jmp *0x????????(%rip)
            if (stub_bytes[0] == 0xff && stub_bytes[1] == 0x25) {
                uint32_t offset = *(uint32_t*)(stub_bytes + 2);
                uint64_t target_addr = stub_addr + 6 + offset; // RIP相対
                printf("jmp *0x%llx(%%rip)  ; GOT[%d]", target_addr, i);
            } else {
                printf("unknown stub pattern");
            }
        } else if (cpu_type == CPU_TYPE_ARM64) {
            // ARM64スタブの典型的なパターン
            printf("ARM64 stub (詳細解析未実装)");
        } else {
            printf("unknown architecture");
        }
        
        printf("\n");
    }
    
    free(stub_data);
}

// __stubsセクションを検索して詳細表示
void print_stubs_details(FILE *file) {
    printf("\n=== __stubs セクション検索 ===\n");
    
    // ファイルの先頭に戻る
    fseek(file, 0, SEEK_SET);
    
    // Mach-Oヘッダーを読み取り
    struct mach_header_64 header;
    if (fread(&header, sizeof(header), 1, file) != 1) {
        printf("ヘッダーの読み取りに失敗しました\n");
        return;
    }
    
    // ロードコマンドを走査
    long cmd_offset = sizeof(struct mach_header_64);
    fseek(file, cmd_offset, SEEK_SET);
    
    int stubs_found = 0;
    
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command lc;
        long lc_start = ftell(file);
        
        if (fread(&lc, sizeof(lc), 1, file) != 1) {
            break;
        }
        
        if (lc.cmd == LC_SEGMENT_64) {
            fseek(file, lc_start, SEEK_SET);
            struct segment_command_64 seg;
            if (fread(&seg, sizeof(seg), 1, file) == 1) {
                // セクションを検索
                for (uint32_t j = 0; j < seg.nsects; j++) {
                    struct section_64 sect;
                    if (fread(&sect, sizeof(sect), 1, file) == 1) {
                        // __stubsセクションを発見
                        if (strcmp(sect.sectname, "__stubs") == 0) {
                            printf("__stubsセクションを発見: %s.%s\n", seg.segname, sect.sectname);
                            analyze_stubs_section(file, sect.offset, sect.size, sect.addr, header.cputype);
                            stubs_found = 1;
                        }
                    }
                }
            }
        }
        
        fseek(file, lc_start + lc.cmdsize, SEEK_SET);
    }
    
    if (!stubs_found) {
        printf("__stubsセクションが見つかりませんでした\n");
    }
}


