#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <math.h>

#include "sha256.h"

#define CHUNK_SIZE     65536
#define MATRIX_BLOCK   1024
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
   SHA-256 PASSWORD HASHING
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
   MATRIX KEY GENERATION
   ========================================================= */

void generateMatrixKeys(
    unsigned char hash[HASH_SIZE],
    unsigned char keys[16]
)
{
    int i;

    for(i = 0; i < 16; i++)
    {
        keys[i] =
            (hash[i] % 20) + 5;
    }
}


/* =========================================================
   SIMPLE PASSWORD-DERIVED KEYSTREAM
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


/* =========================================================
   XOR ENCRYPTION LAYER
   ========================================================= */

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
   BIT OPERATIONS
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
   MATRIX ENCRYPTION ENGINE
   ========================================================= */

void matrixEncryptBits(
    unsigned char *bitArray,
    size_t totalBits,
    int rounds
)
{
    size_t cols;
    int r;

    if(totalBits < 2)
        return;

    cols = totalBits / 2;

    unsigned char *temp =
        (unsigned char *)malloc(totalBits);

    if(temp == NULL)
        return;

    for(r = 0; r < rounds; r++)
    {
        size_t j;
        size_t k = 0;

        unsigned char *row0 =
            (unsigned char *)malloc(cols);

        unsigned char *row1 =
            (unsigned char *)malloc(cols);

        if(row0 == NULL || row1 == NULL)
        {
            free(temp);

            if(row0) free(row0);
            if(row1) free(row1);

            return;
        }

        /* Fill matrix column-wise */

        for(j = 0; j < cols; j++)
        {
            row0[j] = bitArray[k++];
            row1[j] = bitArray[k++];
        }

        /* Diagonal permutation */

        k = 0;

        for(j = 0; j < cols; j++)
        {
            temp[k++] = row0[j];

            temp[k++] =
                row1[(j + 1) % cols];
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


/* =========================================================
   ENCRYPT A BUFFER USING MATRIX TRANSFORM
   ========================================================= */

void encryptChunk(
    unsigned char *buffer,
    size_t bytesRead,
    int rounds
)
{
    size_t totalBits =
        bytesRead * 8;

    unsigned char *bitArray =
        (unsigned char *)malloc(totalBits);

    if(bitArray == NULL)
        return;

    size_t i;
    size_t k = 0;

    unsigned char bits[8];

    /* Convert bytes to bits */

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

    /* Apply matrix encryption */

    matrixEncryptBits(
        bitArray,
        totalBits,
        rounds
    );

    /* Convert bits back to bytes */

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


/* =========================================================
   MATRIX ROUND CALCULATION
   ========================================================= */

int getMatrixRounds(
    unsigned char matrixKeys[16],
    uint64_t blockNumber
)
{
    return
        matrixKeys[
            blockNumber % 16
        ];
}
/* =========================================================
   WRITE SECRET HEADER
   ========================================================= */

int writeSecretFile(
    const char *secretFile,
    FILE_HEADER *header
)
{
    FILE *fp =
        fopen(secretFile, "wb");

    if(fp == NULL)
    {
        printf(
            "Error: Cannot create secret file\n"
        );
        return 0;
    }

    if(
        fwrite(
            header,
            sizeof(FILE_HEADER),
            1,
            fp
        ) != 1
      )
    {
        fclose(fp);

        printf(
            "Error writing secret file\n"
        );

        return 0;
    }

    fclose(fp);

    return 1;
}


/* =========================================================
   FILE ENCRYPTION ENGINE
   ========================================================= */

int encryptFile(
    const char *inputFile,
    const char *outputFile,
    FILE_HEADER *header
)
{
    FILE *fin;
    FILE *fout;

    unsigned char *buffer;

    size_t bytesRead;

    uint64_t offset = 0;

    uint64_t blockNumber = 0;

    fin =
        fopen(
            inputFile,
            "rb"
        );

    if(fin == NULL)
    {
        printf(
            "Error opening input file\n"
        );

        return 0;
    }

    fout =
        fopen(
            outputFile,
            "wb"
        );

    if(fout == NULL)
    {
        fclose(fin);

        printf(
            "Error creating output file\n"
        );

        return 0;
    }

    buffer =
        (unsigned char *)
        malloc(CHUNK_SIZE);

    if(buffer == NULL)
    {
        fclose(fin);
        fclose(fout);

        printf(
            "Memory allocation failed\n"
        );

        return 0;
    }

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
        /* XOR Layer */

        xorBuffer(
            buffer,
            bytesRead,
            offset,
            header->passwordHash
        );

        /* Matrix Layer */

        encryptChunk(
            buffer,
            bytesRead,
            getMatrixRounds(
                header->matrixKeys,
                blockNumber
            )
        );

        /* Write Encrypted Data */

        if(
            fwrite(
                buffer,
                1,
                bytesRead,
                fout
            ) != bytesRead
          )
        {
            printf(
                "Write error\n"
            );

            free(buffer);

            fclose(fin);
            fclose(fout);

            return 0;
        }

        offset += bytesRead;

        blockNumber++;
    }

    free(buffer);

    fclose(fin);
    fclose(fout);

    return 1;
}


/* =========================================================
   GET FILE SIZE
   ========================================================= */

uint64_t getFileSize(
    const char *filename
)
{
    FILE *fp =
        fopen(
            filename,
            "rb"
        );

    uint64_t size;

    if(fp == NULL)
        return 0;

    fseek(
        fp,
        0,
        SEEK_END
    );

    size =
        (uint64_t)
        ftell(fp);

    fclose(fp);

    return size;
}


/* =========================================================
   BUILD FILE HEADER
   ========================================================= */

void buildHeader(
    FILE_HEADER *header,
    uint64_t fileSize,
    const char *password
)
{
    memset(
        header,
        0,
        sizeof(FILE_HEADER)
    );

    header->originalSize =
        fileSize;

    generatePasswordHash(
        password,
        header->passwordHash
    );

    generateMatrixKeys(
        header->passwordHash,
        header->matrixKeys
    );
}

void frequencyAnalysis(
    const char *plainFile,
    const char *cipherFile
)
{
    int plainFreq[256] = {0};
    int cipherFreq[256] = {0};

    FILE *fp;
    int ch;

    fp = fopen(plainFile, "rb");

    if(fp == NULL)
    {
        printf("\nCannot open plaintext file\n");
        return;
    }

    while((ch = fgetc(fp)) != EOF)
    {
        plainFreq[ch]++;
    }

    fclose(fp);

    fp = fopen(cipherFile, "rb");

    if(fp == NULL)
    {
        printf("\nCannot open ciphertext file\n");
        return;
    }

    while((ch = fgetc(fp)) != EOF)
    {
        cipherFreq[ch]++;
    }

    fclose(fp);

    printf("\n\n========================================");
    printf("\n FREQUENCY DISTRIBUTION ANALYSIS");
    printf("\n========================================\n");

    printf("\nByte | Plain | Cipher\n");
    printf("--------------------------\n");

    for(int i = 0; i < 256; i++)
    {
        if(
            plainFreq[i] != 0 ||
            cipherFreq[i] != 0
          )
        {
            printf(
                "%3d  | %5d | %5d\n",
                i,
                plainFreq[i],
                cipherFreq[i]
            );
        }
    }
}

void chiSquareTest(
    const char *cipherFile
)
{
    int freq[256] = {0};

    FILE *fp;

    int ch;

    long totalBytes = 0;

    fp = fopen(cipherFile, "rb");

    if(fp == NULL)
    {
        printf("\nCannot open encrypted file\n");
        return;
    }

    while((ch = fgetc(fp)) != EOF)
    {
        freq[ch]++;
        totalBytes++;
    }

    fclose(fp);

    double expected =
        (double)totalBytes / 256.0;

    double chiSquare = 0.0;

    for(int i = 0; i < 256; i++)
    {
        double diff =
            freq[i] - expected;

        chiSquare +=
            (diff * diff) / expected;
    }

    printf("\n\n========================================");
    printf("\n CHI-SQUARE RANDOMNESS TEST");
    printf("\n========================================\n");

    printf(
        "\nExpected Frequency : %.4f",
        expected
    );

    printf(
        "\nChi-Square Value   : %.4f",
        chiSquare
    );

    printf(
        "\nCritical Value     : 293.2478\n"
    );

    if(chiSquare < 293.2478)
    {
        printf(
            "\nRESULT : PASSED"
            "\nCiphertext appears random.\n"
        );
    }
    else
    {
        printf(
            "\nRESULT : FAILED"
            "\nDistribution not random enough.\n"
        );
    }
}

void nonHomogeneityTest(
    const char *plainFile,
    const char *cipherFile
)
{
    FILE *fp1;
    FILE *fp2;

    int b1;
    int b2;

    long totalBytes = 0;
    long changedBytes = 0;

    fp1 = fopen(
        plainFile,
        "rb"
    );

    fp2 = fopen(
        cipherFile,
        "rb"
    );

    if(fp1 == NULL || fp2 == NULL)
    {
        printf(
            "\nError opening files "
            "for non-homogeneity test\n"
        );
        return;
    }

    while(
        (b1 = fgetc(fp1)) != EOF &&
        (b2 = fgetc(fp2)) != EOF
    )
    {
        totalBytes++;

        if(b1 != b2)
        {
            changedBytes++;
        }
    }

    fclose(fp1);
    fclose(fp2);

    double percentage =
        ((double)changedBytes * 100.0)
        / totalBytes;

    printf("\n\n========================================");
    printf("\n NON-HOMOGENEITY TEST");
    printf("\n========================================\n");

    printf(
        "\nTotal Bytes      : %ld",
        totalBytes
    );

    printf(
        "\nChanged Bytes    : %ld",
        changedBytes
    );

    printf(
        "\nPercentage Change: %.2f %%\n",
        percentage
    );

    if(percentage > 90)
    {
        printf(
            "\nRESULT : HIGH NON-HOMOGENEITY"
            "\nEncryption is strong.\n"
        );
    }
    else
    {
        printf(
            "\nRESULT : LOW NON-HOMOGENEITY"
            "\nEncryption may be weak.\n"
        );
    }
}

/* =========================================================
   MAIN PROGRAM
   ========================================================= */

int main()
{
    char inputFile[260];
    char outputFile[260];
    char secretFile[260];
    char password[PASSWORD_SIZE];

    uint64_t fileSize;

    FILE_HEADER header;

    printf("\n====================================");
    printf("\n CUSTOM MATRIX FILE ENCRYPTOR");
    printf("\n====================================\n");

    printf("\nEnter Source File: ");
    scanf("%259s", inputFile);

    printf("Enter Encrypted File: ");
    scanf("%259s", outputFile);

    printf("Enter Secret Key File: ");
    scanf("%259s", secretFile);

    printf("Enter Password: ");
    scanf("%127s", password);

    fileSize = getFileSize(inputFile);

    if(fileSize == 0)
    {
        printf(
            "\nError: Cannot read source file.\n"
        );

        return 1;
    }

    printf(
        "\nSource File Size: %llu bytes\n",
        (unsigned long long)fileSize
    );

    /* Build encryption header */

    buildHeader(
        &header,
        fileSize,
        password
    );

    /* Save secret information */

    if(
        !writeSecretFile(
            secretFile,
            &header
        )
      )
    {
        return 1;
    }

    printf(
        "\nSecret file created successfully.\n"
    );

    /* Encrypt */

    printf(
    "\nEncrypting...\n"
);

clock_t startEncrypt, endEncrypt;
double encryptTime;

startEncrypt = clock();

    if(
        !encryptFile(
            inputFile,
            outputFile,
            &header
        )
      )
    {
        printf(
            "\nEncryption failed.\n"
        );

        return 1;
    }

    endEncrypt = clock();

encryptTime =
    ((double)(endEncrypt - startEncrypt))
    / CLOCKS_PER_SEC;

printf(
    "\nEncryption Time : %.6f seconds\n",
    encryptTime
);

    printf(
        "\nEncryption completed successfully.\n"
    );

    printf(
        "\nEncrypted File : %s",
        outputFile
    );

    printf(
        "\nSecret File    : %s",
        secretFile
    );

    printf(
        "\nOriginal Size  : %llu bytes\n",
        (unsigned long long)
        header.originalSize
    );

    printf(
    "\nKeep BOTH the password and "
    "secret file safe.\n"
);

frequencyAnalysis(
    inputFile,
    outputFile
);

chiSquareTest(
    outputFile
);

nonHomogeneityTest(
    inputFile,
    outputFile
);

return 0;
}