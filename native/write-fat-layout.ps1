param([Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference='Stop'
# Keep the upstream metadata layout. TG-Guard supplies its own encrypted writer.
$source=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'vendor\src\Common\Fat.c'))
$end=$source.IndexOf('/* Fill the rest of the data area',[StringComparison]::Ordinal)
if ($end -lt 0 -or !$source.Substring(0,$end).Contains('TCalloc (FormatWriteBufferSize)')) {
    throw 'Unexpected VeraCrypt Fat.c layout. Review the metadata adapter before updating.'
}
$layout=$source.Substring(0,$end).Replace('TCalloc (FormatWriteBufferSize)','malloc (FormatWriteBufferSize)')
$layout+=@'
    free(write_buf);
    return 0;
fail:
    free(write_buf);
    return 1;
}
'@
[IO.File]::WriteAllText($Destination,"// TG-Guard: adapted for encrypted metadata output only."+[Environment]::NewLine+$layout)
