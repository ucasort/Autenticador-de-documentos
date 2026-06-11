#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "sha256.h"

int main(int argc, char *argv[]){

    if(argc != 3){
        printf("Uso: %s <arquivo> <hash>\n", argv[0]);
        return 1;
    }

    char *hash_arquivo = argv[2];
    FILE *hash_esperado = fopen(hash_arquivo, "rb");
    if (!hash_esperado) {
        printf("Erro: arquivo '%s' não encontrado!\n", hash_arquivo);
        return 1;
    }

    char *arquivo_file = argv[1];
    FILE *documento_arquivo = fopen(arquivo_file, "rb");
    if (!documento_arquivo) {
        printf("Erro: arquivo '%s' não encontrado!\n", arquivo_file);
        fclose(hash_esperado);
        return 1;
    }

    SHA256_CTX ctx;
    sha256_init(&ctx);

    uint8_t buffer[4096];
    size_t bytes_lidos;

    while((bytes_lidos = fread(buffer, 1, 4096, documento_arquivo)) > 0){
        sha256_update(&ctx, buffer, bytes_lidos);
    }

    uint8_t hash_calculado[32];
    sha256_final(&ctx, hash_calculado);
    char hash_lido[65] = {0};
    fread(hash_lido, 1, 64, hash_esperado);
    char hash_calculado_hex[65] = {0};
    for (int i = 0; i < 32; i++)
        sprintf(&hash_calculado_hex[i*2], "%02x", hash_calculado[i]);

    if (strcmp(hash_lido, hash_calculado_hex) == 0) {
        printf("AUTÊNTICO - arquivo não foi modificado\n");
    } else {
        printf("ADULTERADO - arquivo foi alterado!\n");
    }

    fclose(hash_esperado);
    fclose(documento_arquivo);

    return 0;
}