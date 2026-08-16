#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "sha256.h"

#define CHUNK_SIZE     65536
#define PASSWORD_SIZE  128
#define HASH_SIZE      32

/* =========================================================
   FILE HEADER STRUCTURE
   ========================================================= */

typedef struct
{
    uint64_t originalSize;

    unsigned char passwordHash[HASH_SIZE];

    unsigned char matrixKeys[16];

} FILE_HEADER;


/* =========================================================
   SHA256 PASSWORD HASH
   ========================================================= */

void generatePasswordHash(
    const char *password,
    unsigned char hash[HASH_SIZE]
)
{
    SHA256_CTX ctx;

    sha256_init(&ctx);

    sha256_update(
        &ctx,
        (const uint8_t *)password,
        strlen(password)
    );

    sha256_final(
        &ctx,
        hash
    );
}


/* =========================================================
   VERIFY PASSWORD
   ========================================================= */

int verifyPassword(
    const char *password,
    FILE_HEADER *header
)
{
    unsigned char hash[HASH_SIZE];

    generatePasswordHash(
        password,
        hash
    );

    if(
        memcmp(
            hash,
            header->passwordHash,
            HASH_SIZE
        ) == 0
      )
    {
        return 1;
    }

    return 0;
}


/* =========================================================
   LOAD SECRET FILE
   ========================================================= */

int readSecretFile(
    const char *secretFile,
    FILE_HEADER *header
)
{
    FILE *fp =
        fopen(secretFile, "rb");

    if(fp == NULL)
    {
        printf(
            "Cannot open secret file\n"
        );

        return 0;
    }

    if(
        fread(
            header,
            sizeof(FILE_HEADER),
            1,
            fp
        ) != 1
      )
    {
        fclose(fp);

        printf(
            "Invalid secret file\n"
        );

        return 0;
    }

    fclose(fp);

    return 1;
}


/* =========================================================
   XOR KEYSTREAM
   ========================================================= */

unsigned char keyStreamByte(
    uint64_t position,
    unsigned char hash[HASH_SIZE]
)
{
    return
        hash[position % 32] ^
        hash[(position * 7) % 32] ^
        hash[(position * 13) % 32];
}

void xorBuffer(
    unsigned char *buffer,
    size_t bytesRead,
    uint64_t offset,
    unsigned char hash[HASH_SIZE]
)
{
    size_t i;

    for(i = 0; i < bytesRead; i++)
    {
        buffer[i] ^=
            keyStreamByte(
                offset + i,
                hash
            );
    }
}

/* =========================================================
   BIT CONVERSION
   ========================================================= */

void byteToBits(
    unsigned char byte,
    unsigned char bits[8]
)
{
    int i;

    for(i = 0; i < 8; i++)
    {
        bits[i] =
            (byte >> (7 - i)) & 1;
    }
}

unsigned char bitsToByte(
    unsigned char bits[8]
)
{
    unsigned char value = 0;

    int i;

    for(i = 0; i < 8; i++)
    {
        value =
            (value << 1) |
            bits[i];
    }

    return value;
}


/* =========================================================
   REVERSE MATRIX TRANSFORM
   ========================================================= */

void matrixDecryptBits(
    unsigned char *bitArray,
    size_t totalBits,
    int rounds
)
{
    size_t cols;

    if(totalBits < 2)
        return;

    cols = totalBits / 2;

    unsigned char *temp =
        (unsigned char *)
        malloc(totalBits);

    if(temp == NULL)
        return;

    for(int r = 0; r < rounds; r++)
    {
        size_t j;
        size_t k = 0;

        unsigned char *row0 =
            (unsigned char *)
            malloc(cols);

        unsigned char *row1 =
            (unsigned char *)
            malloc(cols);

        if(row0 == NULL ||
           row1 == NULL)
        {
            free(temp);

            if(row0) free(row0);
            if(row1) free(row1);

            return;
        }

        for(j = 0; j < cols; j++)
        {
            row0[j] =
                bitArray[k++];

            row1[(j + 1) % cols] =
                bitArray[k++];
        }

        k = 0;

        for(j = 0; j < cols; j++)
        {
            temp[k++] = row0[j];
            temp[k++] = row1[j];
        }

        memcpy(
            bitArray,
            temp,
            totalBits
        );

        free(row0);
        free(row1);
    }

    free(temp);
}

int getMatrixRounds(
    unsigned char keys[16],
    uint64_t blockNumber
)
{
    return keys[
        blockNumber % 16
    ];
}

void decryptChunk(
    unsigned char *buffer,
    size_t bytesRead,
    int rounds
)
{
    size_t totalBits =
        bytesRead * 8;

    unsigned char *bitArray =
        (unsigned char *)
        malloc(totalBits);

    if(bitArray == NULL)
        return;

    size_t i;
    size_t k = 0;

    unsigned char bits[8];

    for(i = 0; i < bytesRead; i++)
    {
        byteToBits(
            buffer[i],
            bits
        );

        for(int j = 0; j < 8; j++)
        {
            bitArray[k++] =
                bits[j];
        }
    }

    matrixDecryptBits(
        bitArray,
        totalBits,
        rounds
    );

    k = 0;

    for(i = 0; i < bytesRead; i++)
    {
        for(int j = 0; j < 8; j++)
        {
            bits[j] =
                bitArray[k++];
        }

        buffer[i] =
            bitsToByte(bits);
    }

    free(bitArray);
}

int decryptFile(
    const char *inputFile,
    const char *outputFile,
    FILE_HEADER *header
)
{
    FILE *fin =
        fopen(inputFile, "rb");

    FILE *fout =
        fopen(outputFile, "wb");

    if(fin == NULL || fout == NULL)
    {
        printf("File error\n");
        return 0;
    }

    unsigned char *buffer =
        malloc(CHUNK_SIZE);

    if(buffer == NULL)
        return 0;

    uint64_t offset = 0;
    uint64_t blockNumber = 0;
    uint64_t totalWritten = 0;

    size_t bytesRead;

    while(
        (bytesRead =
            fread(
                buffer,
                1,
                CHUNK_SIZE,
                fin
            )) > 0
    )
    {
        decryptChunk(
            buffer,
            bytesRead,
            getMatrixRounds(
                header->matrixKeys,
                blockNumber
            )
        );

        xorBuffer(
            buffer,
            bytesRead,
            offset,
            header->passwordHash
        );

        if(
            totalWritten +
            bytesRead >
            header->originalSize
          )
        {
            bytesRead =
                header->originalSize -
                totalWritten;
        }

        fwrite(
            buffer,
            1,
            bytesRead,
            fout
        );

        totalWritten += bytesRead;
        offset += bytesRead;
        blockNumber++;
    }

    free(buffer);

    fclose(fin);
    fclose(fout);

    return 1;
}

void verifyRecovery(
    const char *originalFile,
    const char *recoveredFile
)
{
    FILE *fp1 = fopen(originalFile,"rb");
    FILE *fp2 = fopen(recoveredFile,"rb");

    if(fp1 == NULL || fp2 == NULL)
    {
        printf("\nRecovery Verification Skipped\n");
        return;
    }

    int b1,b2;
    long totalBytes = 0;
    long matchedBytes = 0;

    while(
        (b1 = fgetc(fp1)) != EOF &&
        (b2 = fgetc(fp2)) != EOF
    )
    {
        totalBytes++;

        if(b1 == b2)
            matchedBytes++;
    }

    fclose(fp1);
    fclose(fp2);

    printf("\n====================================");
    printf("\nRECOVERY VERIFICATION");
    printf("\n====================================\n");

    printf("\nTotal Bytes   : %ld", totalBytes);
    printf("\nMatched Bytes : %ld", matchedBytes);

    printf(
        "\nRecovery Rate : %.2f %%\n",
        ((double)matchedBytes * 100.0) /
        totalBytes
    );

    if(totalBytes == matchedBytes)
        printf("\nRESULT : PERFECT RECOVERY\n");
    else
        printf("\nRESULT : DATA MISMATCH FOUND\n");
}

int main()
{
    char encryptedFile[260];
    char outputFile[260];
    char secretFile[260];
    char originalFile[260];
    char password[PASSWORD_SIZE];

    FILE_HEADER header;

    printf(
        "\nCUSTOM MATRIX FILE DECRYPTOR\n\n"
    );

    printf(
        "Encrypted File: "
    );
    scanf("%259s",
          encryptedFile);
    printf(
    "Original File: ");

scanf("%259s",
      originalFile);

    printf(
        "Output File: "
    );
    scanf("%259s",
          outputFile);

    printf(
        "Secret File: "
    );
    scanf("%259s",
          secretFile);

    printf(
        "Password: "
    );
    scanf("%127s",
          password);

    if(
        !readSecretFile(
            secretFile,
            &header
        )
      )
    {
        return 1;
    }

    if(
        !verifyPassword(
            password,
            &header
        )
      )
    {
        printf(
            "\nIncorrect Password\n"
        );

        return 1;
    }

    printf(
        "\nPassword Verified\n"
    );

    clock_t startDecrypt,
        endDecrypt;

    double decryptTime;

    startDecrypt = clock();
    
    if(
        !decryptFile(
            encryptedFile,
            outputFile,
            &header
        )
      )
    {
        printf(
            "\nDecryption Failed\n"
        );

        return 1;
    }

    endDecrypt = clock();

    decryptTime =
    ((double)(endDecrypt - startDecrypt))
    / CLOCKS_PER_SEC;

    printf(
    "\nDecryption Time : %.6f seconds\n",
    decryptTime
    );

    printf(
        "\nDecryption Complete\n"
    );

    printf(
    "\nRecovered File: %s\n",
    outputFile
);

    verifyRecovery(
        originalFile,
        outputFile
    );

return 0;

}