// exFAT 1.00 metadata (Microsoft exFAT File System Specification, sections 3, 4, 7).
// Only emits sectors through the new container's encrypted writer. Never opens a drive.
static void le32(BYTE *p, DWORD value) { memcpy(p,&value,sizeof value); }
static DWORD exChecksum(const BYTE *p, DWORD size, BOOL boot) {
    DWORD sum=0;
    for (DWORD i=0; i<size; i++) {
        if (boot && (i==106 || i==107 || i==112)) continue;
        sum=((sum>>1)|(sum<<31))+p[i];
    }
    return sum;
}

static BOOL exLayout(Writer *w, DWORD sectors) {
    // 4 KiB clusters, one FAT. Reserve for the upper bound before subtracting metadata.
    const DWORD spc=8, fatStart=128, tableBytes=65536*2;
    DWORD fatSize=(((sectors/spc+2+127)/128)+7)&~7u;
    DWORD heap=fatStart+fatSize, clusters=(sectors-heap)/spc;
    DWORD bitmapBytes=(clusters+7)/8;
    DWORD table=2+(bitmapBytes+4095)/4096, root=table+tableBytes/4096;
    if (root>=clusters+2) return FALSE;
    BYTE boot[12*SECTOR]={0};
    memcpy(boot,"\xeb\x76\x90" "EXFAT   ",11);
    le32(boot+72,sectors);
    le32(boot+80,fatStart);
    le32(boot+84,fatSize);
    le32(boot+88,heap);
    le32(boot+92,clusters);
    le32(boot+96,root);
    if (!randomBytes(boot+100,4)) return FALSE;
    boot[105]=1; // revision 0x0100
    boot[108]=9; boot[109]=3; boot[110]=1; boot[111]=0x80;
    boot[112]=(BYTE)((root-1)*100/clusters);
    for (int i=1;i<=9;i++) {
        boot[i*SECTOR-2]=0x55;
        boot[i*SECTOR-1]=0xaa;
    }
    DWORD checksum=exChecksum(boot,11*SECTOR,TRUE);
    for (int i=11*SECTOR;i<sizeof boot;i+=4) le32(boot+i,checksum);

    // Uncompressed UTF-16 up-case table, using invariant one-to-one mappings.
    WCHAR *upper=malloc(tableBytes);
    if (!upper) return FALSE;
    for (DWORD i=0;i<65536;i++) {
        WCHAR ch=(WCHAR)i, mapped;
        upper[i]=LCMapStringW(LOCALE_INVARIANT,LCMAP_UPPERCASE,&ch,1,&mapped,1)==1 ? mapped : ch;
    }
    checksum=exChecksum((BYTE*)upper,tableBytes,FALSE);
    ULONGLONG unit=TC_VOLUME_DATA_OFFSET/SECTOR;
    BOOL ok=TRUE;
    for (DWORD s=0;s<heap+(root-1)*spc;s++) {
        BYTE sector[SECTOR]={0};
        if (s<24) memcpy(sector,boot+(s%12)*SECTOR,SECTOR);
        else if (s>=fatStart && s<heap) {
            DWORD first=(s-fatStart)*128;
            for (DWORD j=0;j<128 && first+j<=root;j++) {
                DWORD ix=first+j;
                DWORD val=ix==0 ? 0xfffffff8u :
                    (ix==1 || ix+1==table || ix+1==root || ix==root) ? 0xffffffffu : ix+1;
                le32(sector+4*j,val);
            }
        } else if (s>=heap) {
            DWORD cluster=2+(s-heap)/spc;
            if (cluster<table) {
                DWORD first=(s-heap)*4096;
                for (DWORD j=0;j<4096 && first+j<root-1;j++) sector[j/8]|=1u<<(j%8);
            } else if (cluster<root) {
                memcpy(sector,(BYTE*)upper+(s-heap-(table-2)*spc)*SECTOR,SECTOR);
            } else if (s==heap+(root-2)*spc) {
                sector[0]=0x81; le32(sector+20,2); le32(sector+24,bitmapBytes);
                sector[32]=0x82; le32(sector+36,checksum);
                le32(sector+52,table); le32(sector+56,tableBytes);
            }
        }
        if (!WriteSector(NULL,(char*)sector,NULL,NULL,&unit,0,(PCRYPTO_INFO)w)) { ok=FALSE; break; }
    }
    free(upper);
    return ok;
}
