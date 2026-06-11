#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "sha256.h"


int main(int argc, char *argv[]){

    if(argc != 2){
        printf("Uso: %s <arquivo>\n", argv[0]);
        return 1;
    }

    char *nome_arquivo = argv[1];
    FILE *arquivo = fopen(nome_arquivo, "rb");
    if (!arquivo) {
        printf("Erro: arquivo '%s' não encontrado!\n", nome_arquivo);
        return 1;
    }

    SHA256_CTX ctx;
    sha256_init(&ctx);

    uint8_t buffer[4096];
    size_t bytes_lidos;

    while((bytes_lidos = fread(buffer, 1, 4096, arquivo)) > 0){
        sha256_update(&ctx, buffer, bytes_lidos);
    }

    uint8_t hash[32];
    sha256_final(&ctx, hash);

    char nome_hash[256];
    sprintf(nome_hash, "%s.hash", nome_arquivo);
    FILE *arquivo_hash = fopen(nome_hash, "w");

    if (!arquivo_hash) {
        printf("Erro: não foi possível criar o arquivo '%s'\n", nome_hash);
        fclose(arquivo);
        return 1;
    }

    for (int i = 0; i < 32; i++){
        fprintf(arquivo_hash, "%02x", hash[i]);
    }

    printf("Arquivo: %s\n", nome_arquivo);
    printf("Hash: ");
    for (int i = 0; i < 32; i++) {
        printf("%02x", hash[i]);
    }
    printf("\nSalvo em: %s\n", nome_hash);

    fclose(arquivo_hash);
    fclose(arquivo);

    return 0;
}