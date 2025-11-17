# Run against all .lnk files in each user's Recent folder (excluding Default*/Public)

param(
    [string]$UsersRoot = "C:\Users",
    # When present, remove *Hex properties from the output objects (recursively)
    [switch]$NoHex 
)


Add-Type -AssemblyName System.Windows.Forms

function Convert-FileTime($byteArray) {
    $fileTime = [BitConverter]::ToInt64($byteArray, 0)
    if ($fileTime -eq 0) { return $null }
    return [DateTime]::FromFileTimeUtc($fileTime)
}

# --- recursively remove hex-like fields from any object graph ---
function Remove-HexFields {
    param(
        [Parameter(ValueFromPipeline = $true)]
        [AllowNull()]
        [object]$InputObject
    )

    begin{
        #Predicate to decide which properties to remove
        $hexNamePredicates = {
            param($name)
            if ($name -match 'Hex$') { return $true }   # e.g., RawHex, DataHex, RawIDListHex
            if ($name -in @('_Raw')) { return $true }   # raw numeric hex fields you added
            return $false
        }

        # Local recursive worker to avoid re-parsing attributes in every call
        function _Strip {
            param([AllowNull()][object]$obj)

            if ($null -eq $obj) { return $null }

            # Recurse arrays / enumerables (but not strings)
            if ($obj -is [System.Collections.IEnumerable] -and -not ($obj -is [string])) {
                $out = New-Object System.Collections.ArrayList
                foreach ($item in $obj) {
                    [void]$out.Add((_Strip $item))
                }
                return ,$out.ToArray()
            }

            # Hashtable
            if ($obj -is [hashtable]) {
                $ht = @{}
                foreach ($k in $obj.Keys) {
                    if (& $hexNamePredicates $k) { continue }
                    $ht[$k] = _Strip $obj[$k]
                }
                return $ht
            }

            # PSCustomObject / other PSObject
            if ($obj -is [psobject]) {
                $clone = [pscustomobject]@{}
                foreach ($p in $obj.PSObject.Properties) {
                    if (& $hexNamePredicates $p.Name) { continue }
                    $clone | Add-Member -NotePropertyName $p.Name -NotePropertyValue (_Strip $p.Value)
                }
                return $clone
            }

            # Primitive types
            return $obj
        }
    }
    process {
        if ($null -eq $InputObject) { return $null }
        return (_Strip $InputObject)
    }
}

# Define all 27 LinkFlags bit masks
$flags = @{
    HasLinkTargetIDList             = 0x00000001
    HasLinkInfo                     = 0x00000002
    HasName                         = 0x00000004
    HasRelativePath                 = 0x00000008
    HasWorkingDir                   = 0x00000010
    HasArguments                    = 0x00000020
    HasIconLocation                 = 0x00000040
    IsUnicode                       = 0x00000080
    ForceNoLinkInfo                 = 0x00000100
    HasExpString                    = 0x00000200
    RunInSeparateProcess            = 0x00000400
    Unused1                         = 0x00000800
    HasDarwinID                     = 0x00001000
    RunAsUser                       = 0x00002000
    HasExpIcon                      = 0x00004000
    NoPidlAlias                     = 0x00008000
    Unused2                         = 0x00010000
    RunWithShimLayer                = 0x00020000
    ForceNoLinkTrack                = 0x00040000
    EnableTargetMetadata            = 0x00080000
    DisableLinkPathTracking         = 0x00100000
    DisableKnownFolderTracking      = 0x00200000
    DisableKnownFolderAlias         = 0x00400000
    AllowLinkToLink                 = 0x00800000
    UnaliasOnSave                   = 0x01000000
    PreferEnvironmentPath           = 0x02000000
    KeepLocalIDListForUNCTarget     = 0x04000000
}

# Define FileAttributes bit masks
$attributes = @{
    FILE_ATTRIBUTE_READONLY            = 0x00000001
    FILE_ATTRIBUTE_HIDDEN              = 0x00000002
    FILE_ATTRIBUTE_SYSTEM              = 0x00000004
    Reserved1                          = 0x00000008
    FILE_ATTRIBUTE_DIRECTORY           = 0x00000010
    FILE_ATTRIBUTE_ARCHIVE             = 0x00000020
    Reserved2                          = 0x00000040
    FILE_ATTRIBUTE_NORMAL              = 0x00000080
    FILE_ATTRIBUTE_TEMPORARY           = 0x00000100
    FILE_ATTRIBUTE_SPARSE_FILE         = 0x00000200
    FILE_ATTRIBUTE_REPARSE_POINT       = 0x00000400
    FILE_ATTRIBUTE_COMPRESSED          = 0x00000800
    FILE_ATTRIBUTE_OFFLINE             = 0x00001000
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED = 0x00002000
    FILE_ATTRIBUTE_ENCRYPTED           = 0x00004000
}


# ---------------- Core Parser for ONE .lnk ----------------
function Parse-LnkFile {
    param([Parameter(Mandatory)][string]$LnkPath)

    # Read the file
    try {
        $bytes = [System.IO.File]::ReadAllBytes($LnkPath)
    } catch {
        Write-Verbose "Failed to read '$LnkPath': $_"
        return $null
    }

    # ---------------- SHELL_LINK_HEADER ----------------
    function Get-GuidFrom16 {
        param([byte[]]$b16)
        if ($b16.Length -ne 16) { throw "Get-GuidFrom16: need exactly 16 bytes." }
        # CLSID fields are stored little-endian for first 3 parts
        $d1 = [BitConverter]::ToUInt32($b16, 0)
        $d2 = [BitConverter]::ToUInt16($b16, 4)
        $d3 = [BitConverter]::ToUInt16($b16, 6)
        $d4 = $b16[8..15]
        $p3 = [System.BitConverter]::ToString($d4[0..1]) -replace '-', ''
        $p4 = [System.BitConverter]::ToString($d4[2..7]) -replace '-', ''
        return ('{0}-{1}-{2}-{3}-{4}' -f $d1.ToString('x8'), $d2.ToString('x4'), $d3.ToString('x4'), $p3, $p4).ToUpper()
    }

    $HeaderOffset = 0
    $HeaderSize   = [BitConverter]::ToUInt32($bytes, $HeaderOffset)
    if ($HeaderSize -ne 0x4C) { throw "Invalid ShellLinkHeader size ($HeaderSize). Expected 0x4C." }  # Spec requires 0x4C (76) bytes.  [1](https://github.com/securifybv/ShellLink/blob/master/Flags/LinkFlags.cs)

    # LinkCLSID: 16 bytes at offset 4
    $LinkCLSID = [Guid](Get-GuidFrom16 ($bytes[4..19]))
    if ($LinkCLSID.ToString().ToUpper() -ne "00021401-0000-0000-C000-000000000046") {
        throw "Invalid LinkCLSID ($LinkCLSID). Expected 00021401-0000-0000-C000-000000000046."
    }

    # Core numeric fields
    $LinkFlags    = [BitConverter]::ToUInt32($bytes, 20)
    $FileAttrs    = [BitConverter]::ToUInt32($bytes, 24)
    $CreationTime = Convert-FileTime $bytes[28..35]
    $AccessTime   = Convert-FileTime $bytes[36..43]
    $WriteTime    = Convert-FileTime $bytes[44..51]
    $FileSize     = [BitConverter]::ToUInt32($bytes, 52)
    $IconIndex    = [BitConverter]::ToInt32($bytes, 56)
    $ShowCommand  = [BitConverter]::ToUInt32($bytes, 60)

    # HotKey is at offset 64 (0x40) for 2 bytes; then 3 reserved DWORDs (12 bytes)  [1](https://github.com/securifybv/ShellLink/blob/master/Flags/LinkFlags.cs)
    $hotKeyOffset = 64
    $hotKeyLow  = $bytes[$hotKeyOffset]     # Virtual-key code
    $hotKeyHigh = $bytes[$hotKeyOffset + 1] # Modifiers: bit0=Shift, bit1=Ctrl, bit2=Alt
    $HotKeyObj = [PSCustomObject]@{
        VirtualKeyCode = $hotKeyLow
        VirtualKeyName = if ($hotKeyLow -eq 0) { "None" } else { [System.Windows.Forms.Keys]$hotKeyLow }
        Shift   = ($hotKeyHigh -band 0x01) -ne 0
        Control = ($hotKeyHigh -band 0x02) -ne 0
        Alt     = ($hotKeyHigh -band 0x04) -ne 0
    }

    # Parse LinkFlags into PSCustomObject (+ raw hex for quick reference)
    $LinkFlagsObj = [PSCustomObject]@{ _Raw = ('0x{0:X8}' -f $LinkFlags) }
    foreach ($flag in $flags.Keys) {
        $LinkFlagsObj | Add-Member -NotePropertyName $flag -NotePropertyValue ((($LinkFlags -band $flags[$flag]) -ne 0))
    }

    # Parse FileAttributes into PSCustomObject (+ raw hex)
    $FileAttributesObj = [PSCustomObject]@{ _Raw = ('0x{0:X8}' -f $FileAttrs) }
    foreach ($attr in $attributes.Keys) {
        $FileAttributesObj | Add-Member -NotePropertyName $attr -NotePropertyValue ((($FileAttrs -band $attributes[$attr]) -ne 0))
    }

    # Hex dump (header only) for forensics/diffing (optional)
    $HeaderRawHex = [System.BitConverter]::ToString($bytes[$HeaderOffset..($HeaderOffset + $HeaderSize - 1)]) -replace '-', ' '

    $ShellLinkHeader = [PSCustomObject]@{
        Offset          = $HeaderOffset
        Size            = $HeaderSize
        LinkCLSID       = $LinkCLSID
        LinkFlags       = $LinkFlagsObj
        FileAttributes  = $FileAttributesObj
        CreationTime    = $CreationTime
        AccessTime      = $AccessTime
        WriteTime       = $WriteTime
        FileSize        = $FileSize
        IconIndex       = $IconIndex
        ShowCommand     = $ShowCommand
        HotKey          = $HotKeyObj
        RawHex          = $HeaderRawHex
    }

    # Maintain the unified moving pointer for downstream sections:

    # ---------------- LINKTARGET_IDLIST ----------------
    $LinkTargetIDList = $null

    $currentOffset = $HeaderSize  # 0x4C per spec

    if ($LinkFlagsObj.HasLinkTargetIDList) {
        # IDListSize (UInt16)
        $idListSize = [BitConverter]::ToUInt16($bytes, $currentOffset)
        $idListStart = $currentOffset + 2

        # Guard against short or malformed files
        if ($idListSize -lt 2 -or ($idListStart + $idListSize) -gt $bytes.Length) {
            throw "Invalid IDListSize ($idListSize) or truncated file."
        }

        # Pull the raw IDList bytes (includes the terminating TerminalID)
        $idListBytes = $bytes[$idListStart..($idListStart + $idListSize - 1)]

        # Verify TerminalID (last 2 bytes) == 0x0000 (per spec)
        $terminalId = [BitConverter]::ToUInt16($idListBytes, $idListBytes.Length - 2)
        $terminalOk = ($terminalId -eq 0)

        # Walk ItemIDs until TerminalID
        $items = New-Object System.Collections.Generic.List[object]
        $pos = 0
        $idx = 0
        while ($pos -lt ($idListSize - 2)) {  # exclude final TerminalID
            if (($pos + 2) -gt ($idListSize - 2)) { break }  # not enough for ItemIDSize
            $itemSize = [BitConverter]::ToUInt16($idListBytes, $pos)

            if ($itemSize -lt 2) {
                # Per SHITEMID, size includes the size field itself; must be >= 2
                break
            }
            if (($pos + $itemSize) -gt ($idListSize - 2)) {
                # Item would run into TerminalID or past end -> stop
                break
            }

            $dataLen   = $itemSize - 2
            $dataStart = $pos + 2
            $dataEnd   = $dataStart + $dataLen - 1
            $data      = if ($dataLen -gt 0) { $idListBytes[$dataStart..$dataEnd] } else { @() }

            $itemObj = [PSCustomObject]@{
                Index       = $idx
                ItemIDSize  = $itemSize
                TypeByte    = if ($dataLen -gt 0) { ('0x{0:X2}' -f $data[0]) } else { $null }
                DataLength  = $dataLen
                DataHex     = if ($dataLen -gt 0) { [System.BitConverter]::ToString($data) -replace '-', ' ' } else { "" }
            }
            $items.Add($itemObj) | Out-Null

            $pos += $itemSize
            $idx++
        }

        $LinkTargetIDList = [PSCustomObject]@{
            Offset       = $currentOffset
            IDListSize   = $idListSize
            TerminalID   = ('0x{0:X4}' -f $terminalId)
            TerminalOK   = $terminalOk
            ItemIDs      = $items
            RawIDListHex = [System.BitConverter]::ToString($idListBytes) -replace '-', ' '
        }

        # Advance offset past LinkTargetIDList to keep parsing in order
        $currentOffset = $idListStart + $idListSize
    }

    # ---------------- LINKINFO ----------------
    $LinkInfo = $null

    function Read-NullTerminatedString {
        param(
            [byte[]]$Buffer,
            [int]$Offset,
            [bool]$Unicode = $false
        )
        if ($Offset -lt 0 -or $Offset -ge $Buffer.Length) { return $null }

        if ($Unicode) {
            # Read UTF-16LE until 0x0000
            $i = $Offset
            while ($i + 1 -lt $Buffer.Length) {
                if ($Buffer[$i] -eq 0 -and $Buffer[$i + 1] -eq 0) { break }
                $i += 2
            }
            $len = $i - $Offset
            if ($len -lt 0) { return $null }
            return [System.Text.Encoding]::Unicode.GetString($Buffer, $Offset, $len)
        } else {
            # ANSI (system code page) — use Default encoding
            $i = $Offset
            while ($i -lt $Buffer.Length -and $Buffer[$i] -ne 0) { $i++ }
            $len = $i - $Offset
            if ($len -lt 0) { return $null }
            return [System.Text.Encoding]::Default.GetString($Buffer, $Offset, $len)
        }
    }

    if ($LinkFlagsObj.HasLinkInfo) {

        # Basic size and header
        $liStart = $currentOffset
        $LinkInfoSize         = [BitConverter]::ToUInt32($bytes, $liStart + 0)
        $LinkInfoHeaderSize   = [BitConverter]::ToUInt32($bytes, $liStart + 4)
        $LinkInfoFlags        = [BitConverter]::ToUInt32($bytes, $liStart + 8)

        # Bounds validation
        if ($LinkInfoSize -lt 0x1C) {
            throw "LinkInfoSize too small ($LinkInfoSize) at offset $liStart."
        }
        if (($liStart + $LinkInfoSize) -gt $bytes.Length) {
            throw "LinkInfo extends past end of file."
        }

        # Offsets present in all headers
        $VolumeIDOffset                     = [BitConverter]::ToUInt32($bytes, $liStart + 12)
        $LocalBasePathOffset                = [BitConverter]::ToUInt32($bytes, $liStart + 16)
        $CommonNetworkRelativeLinkOffset    = [BitConverter]::ToUInt32($bytes, $liStart + 20)
        $CommonPathSuffixOffset             = [BitConverter]::ToUInt32($bytes, $liStart + 24)

        # Optional Unicode offsets if LinkInfoHeaderSize >= 0x24 (36)
        $LocalBasePathOffsetUnicode         = $null
        $CommonPathSuffixOffsetUnicode      = $null
        if ($LinkInfoHeaderSize -ge 0x24) {
            $LocalBasePathOffsetUnicode    = [BitConverter]::ToUInt32($bytes, $liStart + 28)
            $CommonPathSuffixOffsetUnicode = [BitConverter]::ToUInt32($bytes, $liStart + 32)
        }

        # Helper to check an offset is inside this LinkInfo block
        function Test-OffsetInLinkInfo([uint32]$off) {
            if ($off -eq 0) { return $false }
            return ($off -lt $LinkInfoSize)
        }

        # Decode flags bits we care about
        $flag_VolumeIDAndLocalBasePath = (($LinkInfoFlags -band 0x00000001) -ne 0)  # 'A' bit in spec
        # (Other bits exist but are not essential for a minimal parser)

        # --- Parse VolumeID (optional) ---
        $VolumeID = $null
        if ($flag_VolumeIDAndLocalBasePath -and (Test-OffsetInLinkInfo $VolumeIDOffset)) {
            $volAbs = $liStart + $VolumeIDOffset
            $VolumeIDSize            = [BitConverter]::ToUInt32($bytes, $volAbs + 0)
            $DriveType               = [BitConverter]::ToUInt32($bytes, $volAbs + 4)
            $DriveSerialNumber       = [BitConverter]::ToUInt32($bytes, $volAbs + 8)
            $VolumeLabelOffset       = [BitConverter]::ToUInt32($bytes, $volAbs + 12)

            # If VolumeLabelOffset == 0x14, a Unicode offset follows at +16
            $VolumeLabelOffsetUnicode = $null
            $volLabelAbs = $null
            $volLabel    = $null

            if ($VolumeLabelOffset -eq 0x14) {
                $VolumeLabelOffsetUnicode = [BitConverter]::ToUInt32($bytes, $volAbs + 16)
                if ($VolumeLabelOffsetUnicode -gt 0 -and $VolumeLabelOffsetUnicode -lt $VolumeIDSize) {
                    $volLabelAbs = $volAbs + $VolumeLabelOffsetUnicode
                    $volLabel    = Read-NullTerminatedString -Buffer $bytes -Offset $volLabelAbs -Unicode $true
                }
            } elseif ($VolumeLabelOffset -gt 0 -and $VolumeLabelOffset -lt $VolumeIDSize) {
                $volLabelAbs = $volAbs + $VolumeLabelOffset
                $volLabel    = Read-NullTerminatedString -Buffer $bytes -Offset $volLabelAbs -Unicode:$false
            }

            $VolumeID = [PSCustomObject]@{
                Offset            = $VolumeIDOffset
                VolumeIDSize      = $VolumeIDSize
                DriveType         = $DriveType       # see DRIVE_* meanings
                DriveSerialNumber = ('0x{0:X8}' -f $DriveSerialNumber)
                VolumeLabel       = $volLabel
            }
        }

        # --- Parse LocalBasePath / LocalBasePathUnicode (optional) ---
        $LocalBasePath        = $null
        $LocalBasePathUnicode = $null

        if ($flag_VolumeIDAndLocalBasePath -and (Test-OffsetInLinkInfo $LocalBasePathOffset)) {
            $LocalBasePath = Read-NullTerminatedString -Buffer $bytes -Offset ($liStart + $LocalBasePathOffset) -Unicode:$false
        }
        if ($flag_VolumeIDAndLocalBasePath -and $null -ne $LocalBasePathOffsetUnicode -and (Test-OffsetInLinkInfo $LocalBasePathOffsetUnicode)) {
            $LocalBasePathUnicode = Read-NullTerminatedString -Buffer $bytes -Offset ($liStart + $LocalBasePathOffsetUnicode) -Unicode:$true
        }

        # --- Parse CommonNetworkRelativeLink (optional) ---
        # For now we surface the raw bytes; full CNRL parsing can be added later.
        $CommonNetworkRelativeLink = $null
        if (Test-OffsetInLinkInfo $CommonNetworkRelativeLinkOffset) {
            $cnrlStart = $liStart + $CommonNetworkRelativeLinkOffset
            # The CNRL structure starts with a 4-byte size
            $cnrlSize = [BitConverter]::ToUInt32($bytes, $cnrlStart)
            if ($cnrlSize -gt 0 -and ($CommonNetworkRelativeLinkOffset + $cnrlSize) -le $LinkInfoSize) {
                $cnrlBytes = $bytes[$cnrlStart..($cnrlStart + $cnrlSize - 1)]
                $CommonNetworkRelativeLink = [PSCustomObject]@{
                    Offset   = $CommonNetworkRelativeLinkOffset
                    Size     = $cnrlSize
                    RawHex   = [System.BitConverter]::ToString($cnrlBytes) -replace '-', ' '
                }
            }
        }

        # --- Parse CommonPathSuffix / CommonPathSuffixUnicode (required/optional) ---
        $CommonPathSuffix        = $null
        $CommonPathSuffixUnicode = $null
        if (Test-OffsetInLinkInfo $CommonPathSuffixOffset) {
            $CommonPathSuffix = Read-NullTerminatedString -Buffer $bytes -Offset ($liStart + $CommonPathSuffixOffset) -Unicode:$false
        }
        if ($null -ne $CommonPathSuffixOffsetUnicode  -and (Test-OffsetInLinkInfo $CommonPathSuffixOffsetUnicode)) {
            $CommonPathSuffixUnicode = Read-NullTerminatedString -Buffer $bytes -Offset ($liStart + $CommonPathSuffixOffsetUnicode) -Unicode:$true
        }

        # Build the LinkInfo object
        $LinkInfo = [PSCustomObject]@{
            Offset                         = $liStart
            LinkInfoSize                   = $LinkInfoSize
            LinkInfoHeaderSize             = $LinkInfoHeaderSize
            LinkInfoFlags                  = ('0x{0:X8}' -f $LinkInfoFlags)
            VolumeIDOffset                 = $VolumeIDOffset
            LocalBasePathOffset            = $LocalBasePathOffset
            CommonNetworkRelativeLinkOffset= $CommonNetworkRelativeLinkOffset
            CommonPathSuffixOffset         = $CommonPathSuffixOffset
            LocalBasePathOffsetUnicode     = $LocalBasePathOffsetUnicode
            CommonPathSuffixOffsetUnicode  = $CommonPathSuffixOffsetUnicode

            VolumeID                       = $VolumeID
            LocalBasePath                  = $LocalBasePath
            LocalBasePathUnicode           = $LocalBasePathUnicode
            CommonNetworkRelativeLink      = $CommonNetworkRelativeLink
            CommonPathSuffix               = $CommonPathSuffix
            CommonPathSuffixUnicode        = $CommonPathSuffixUnicode
        }

        # Advance the moving offset for subsequent sections (StringData / ExtraData)
        $currentOffset = $liStart + $LinkInfoSize
    }

    # ---------------- STRING_DATA ----------------
    $StringData = $null

    function Read-StringData {
        param(
            [byte[]]$Buffer,
            [ref]$OffsetRef,       # in/out: absolute offset into $Buffer
            [bool]$Unicode
        )

        $off = $OffsetRef.Value
        if ($off + 2 -gt $Buffer.Length) { return $null }

        # CountCharacters is a UInt16
        $charCount = [BitConverter]::ToUInt16($Buffer, $off)
        $off += 2

        if ($charCount -eq 0) {
            $OffsetRef.Value = $off
            return ""
        }

        if ($Unicode) {
            $byteLen = [int]$charCount * 2
            if ($off + $byteLen -gt $Buffer.Length) { return $null }
            $s = [System.Text.Encoding]::Unicode.GetString($Buffer, $off, $byteLen)
            $off += $byteLen
        } else {
            $byteLen = [int]$charCount
            if ($off + $byteLen -gt $Buffer.Length) { return $null }
            $s = [System.Text.Encoding]::Default.GetString($Buffer, $off, $byteLen)
            $off += $byteLen
        }

        $OffsetRef.Value = $off
        return $s
    }

    # Build StringData only if any of the string flags are present
    $needsStringData =
        $LinkFlagsObj.HasName         -or
        $LinkFlagsObj.HasRelativePath -or
        $LinkFlagsObj.HasWorkingDir   -or
        $LinkFlagsObj.HasArguments    -or
        $LinkFlagsObj.HasIconLocation

    if ($needsStringData) {

        $isUnicode = $LinkFlagsObj.IsUnicode  # per spec, then strings here are Unicode; else ANSI/system code page. [2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/ae350202-3ba9-4790-9e9e-98935f4ee5af)

        $StringData = [PSCustomObject]@{
            Offset                   = $currentOffset
            NameString               = $null
            RelativePath             = $null
            WorkingDir               = $null
            CommandLineArguments     = $null
            IconLocation             = $null
            Encoding                 = if ($isUnicode) { "Unicode (UTF-16LE)" } else { "ANSI (system code page)" }
        }

        # We must read strings in the canonical order defined by the spec:
        # [NAME_STRING] [RELATIVE_PATH] [WORKING_DIR] [COMMAND_LINE_ARGUMENTS] [ICON_LOCATION] citeturn3search29
        $offRef = [ref]$currentOffset

        if ($LinkFlagsObj.HasName) {
            $StringData.NameString = Read-StringData -Buffer $bytes -OffsetRef $offRef -Unicode:$isUnicode
        }
        if ($LinkFlagsObj.HasRelativePath) {
            $StringData.RelativePath = Read-StringData -Buffer $bytes -OffsetRef $offRef -Unicode:$isUnicode
        }
        if ($LinkFlagsObj.HasWorkingDir) {
            $StringData.WorkingDir = Read-StringData -Buffer $bytes -OffsetRef $offRef -Unicode:$isUnicode
        }
        if ($LinkFlagsObj.HasArguments) {
            $StringData.CommandLineArguments = Read-StringData -Buffer $bytes -OffsetRef $offRef -Unicode:$isUnicode
        }
        if ($LinkFlagsObj.HasIconLocation) {
            $StringData.IconLocation = Read-StringData -Buffer $bytes -OffsetRef $offRef -Unicode:$isUnicode
        }

        # Advance the moving offset
        $currentOffset = $offRef.Value
    }

    # ---------------- EXTRA_DATA ----------------

    # Helper: read GUID in "packet representation" (little-endian fields)
    function Read-GuidPacket {
        param([byte[]]$Buffer, [int]$Offset)
        $d1 = [BitConverter]::ToUInt32($Buffer, $Offset + 0)
        $d2 = [BitConverter]::ToUInt16($Buffer, $Offset + 4)
        $d3 = [BitConverter]::ToUInt16($Buffer, $Offset + 6)
        $d4 = $Buffer[($Offset + 8)..($Offset + 15)]
        $p3 = [System.BitConverter]::ToString($d4[0..1]) -replace '-', ''
        $p4 = [System.BitConverter]::ToString($d4[2..7]) -replace '-', ''
        return ('{0}-{1}-{2}-{3}-{4}' -f `
            $d1.ToString('x8'), $d2.ToString('x4'), $d3.ToString('x4'), $p3, $p4).ToUpper()
    }

    # Make sure $ExtraData exists like in your initial skeleton
    $ExtraData = [PSCustomObject]@{
        ConsoleDataBlock          = $null
        TrackerDataBlock          = $null
        SpecialFolderDataBlock    = $null
        PropertyStoreDataBlock    = $null
        EnvironmentVariableDataBlock = $null
        IconEnvironmentDataBlock  = $null
        AllBlocks                 = @()   # every parsed block (including unknown)
    }

    # Walk *EXTRA_DATA until TerminalBlock (DWORD < 4), then stop
    $pos = $currentOffset
    while ($pos + 4 -le $bytes.Length) {
        $blockSize = [BitConverter]::ToUInt32($bytes, $pos)
        if ($blockSize -lt 4) {
            # TerminalBlock reached (commonly 0x00000000)
            $pos += 4
            break
        }
        if ($pos + $blockSize -gt $bytes.Length) {
            # Malformed/truncated; bail out safely
            break
        }

        $sig = [BitConverter]::ToUInt32($bytes, $pos + 4)
        $blockBytes = $bytes[$pos..($pos + $blockSize - 1)]
        $blockObj = $null

        switch ($sig) {

            0xA0000002 {  # ConsoleDataBlock (size MUST be 0xCC)
                # Offsets relative to block start (see spec)
                $FillAttributes           = [BitConverter]::ToUInt16($bytes, $pos + 8)
                $PopupFillAttributes      = [BitConverter]::ToUInt16($bytes, $pos + 10)
                $ScreenBufferSizeX        = [BitConverter]::ToInt16($bytes,  $pos + 12)
                $ScreenBufferSizeY        = [BitConverter]::ToInt16($bytes,  $pos + 14)
                $WindowSizeX              = [BitConverter]::ToInt16($bytes,  $pos + 16)
                $WindowSizeY              = [BitConverter]::ToInt16($bytes,  $pos + 18)
                $WindowOriginX            = [BitConverter]::ToInt16($bytes,  $pos + 20)
                $WindowOriginY            = [BitConverter]::ToInt16($bytes,  $pos + 22)
                $FontSize                 = [BitConverter]::ToUInt32($bytes, $pos + 32)
                $FontFamily               = [BitConverter]::ToUInt32($bytes, $pos + 36)
                $FontWeight               = [BitConverter]::ToUInt32($bytes, $pos + 40)
                $FaceNameBytes            = $bytes[($pos + 44)..($pos + 44 + 64 - 1)]
                $FaceName                 = [Text.Encoding]::Unicode.GetString($FaceNameBytes) `
                                            -replace "`0+$",""
                $CursorSize               = [BitConverter]::ToUInt32($bytes, $pos + 108)
                $FullScreen               = [BitConverter]::ToUInt32($bytes, $pos + 112)
                $QuickEdit                = [BitConverter]::ToUInt32($bytes, $pos + 116)
                $InsertMode               = [BitConverter]::ToUInt32($bytes, $pos + 120)
                $AutoPosition             = [BitConverter]::ToUInt32($bytes, $pos + 124)
                $HistoryBufferSize        = [BitConverter]::ToUInt32($bytes, $pos + 128)
                $NumberOfHistoryBuffers   = [BitConverter]::ToUInt32($bytes, $pos + 132)
                $HistoryNoDup             = [BitConverter]::ToUInt32($bytes, $pos + 136)
                # ColorTable: 16 x 4-byte COLORREF
                $colorStart = $pos + 140
                $colors = for ($i=0; $i -lt 16; $i++) {
                    $c = [BitConverter]::ToUInt32($bytes, $colorStart + ($i * 4))
                    ('#' + ($c -band 0xFFFFFF).ToString('X6'))  # RGB
                }

                $blockObj = [PSCustomObject]@{
                    Type                    = 'ConsoleDataBlock'
                    Offset                  = $pos
                    BlockSize               = $blockSize
                    FillAttributes          = ('0x{0:X4}' -f $FillAttributes)
                    PopupFillAttributes     = ('0x{0:X4}' -f $PopupFillAttributes)
                    ScreenBufferSize        = @{ X=$ScreenBufferSizeX; Y=$ScreenBufferSizeY }
                    WindowSize              = @{ X=$WindowSizeX;   Y=$WindowSizeY }
                    WindowOrigin            = @{ X=$WindowOriginX; Y=$WindowOriginY }
                    FontSize                = $FontSize
                    FontFamily              = $FontFamily
                    FontWeight              = $FontWeight
                    FaceName                = $FaceName
                    CursorSize              = $CursorSize
                    FullScreen              = [bool]$FullScreen
                    QuickEdit               = [bool]$QuickEdit
                    InsertMode              = [bool]$InsertMode
                    AutoPosition            = [bool]$AutoPosition
                    HistoryBufferSize       = $HistoryBufferSize
                    NumberOfHistoryBuffers  = $NumberOfHistoryBuffers
                    HistoryNoDup            = [bool]$HistoryNoDup
                    ColorTable              = $colors
                }
                if (-not $ExtraData.ConsoleDataBlock) { $ExtraData.ConsoleDataBlock = $blockObj }
            }

            0xA0000003 {  # TrackerDataBlock (Droid/DroidBirth + MachineID)
                $Length    = [BitConverter]::ToUInt32($bytes, $pos + 8)
                $Version   = [BitConverter]::ToUInt32($bytes, $pos + 12)
                # MachineID: 16 bytes ANSI (null-terminated)
                $nameBytes = $bytes[($pos + 16)..($pos + 31)]
                $machineId = ([Text.Encoding]::Default.GetString($nameBytes) -split "`0")[0]
                # Two GUIDs for Droid and two for DroidBirth (GUID packet representation)
                $droid1    = Read-GuidPacket $bytes ($pos + 32)
                $droid2    = Read-GuidPacket $bytes ($pos + 48)
                $birth1    = Read-GuidPacket $bytes ($pos + 64)
                $birth2    = Read-GuidPacket $bytes ($pos + 80)

                $blockObj = [PSCustomObject]@{
                    Type       = 'TrackerDataBlock'
                    Offset     = $pos
                    BlockSize  = $blockSize
                    Length     = $Length
                    Version    = $Version
                    MachineID  = $machineId
                    Droid      = @($droid1, $droid2)
                    DroidBirth = @($birth1, $birth2)
                }
                if (-not $ExtraData.TrackerDataBlock) { $ExtraData.TrackerDataBlock = $blockObj }
            }

            0xA0000005 {  # SpecialFolderDataBlock
                $specialId = [BitConverter]::ToUInt32($bytes, $pos + 8)
                $offset    = [BitConverter]::ToUInt32($bytes, $pos + 12)
                $blockObj  = [PSCustomObject]@{
                    Type            = 'SpecialFolderDataBlock'
                    Offset          = $pos
                    BlockSize       = $blockSize
                    SpecialFolderID = $specialId
                    OffsetInIDList  = $offset
                }
                if (-not $ExtraData.SpecialFolderDataBlock) { $ExtraData.SpecialFolderDataBlock = $blockObj }
            }

            0xA0000009 {  # PropertyStoreDataBlock (Serialized property storage)
                # We surface first few bytes for quick insight and keep raw store
                $psStart    = $pos + 8
                $psSize     = if ($psStart + 4 -le ($pos + $blockSize)) { [BitConverter]::ToUInt32($bytes, $psStart) } else { $null }
                $psVersion  = if ($psStart + 8 -le ($pos + $blockSize)) { [BitConverter]::ToUInt32($bytes, $psStart + 4) } else { $null }
                $psBytes    = $bytes[$psStart..($pos + $blockSize - 1)]
                $blockObj   = [PSCustomObject]@{
                    Type       = 'PropertyStoreDataBlock'
                    Offset     = $pos
                    BlockSize  = $blockSize
                    StorageSize= $psSize
                    Version    = if ($null -ne $psVersion) { ('0x{0:X8}' -f $psVersion) } else { $null } # often 0x53505331 'SPS1'
                    RawHex     = [BitConverter]::ToString($psBytes) -replace '-', ' '
                }
                if (-not $ExtraData.PropertyStoreDataBlock) { $ExtraData.PropertyStoreDataBlock = $blockObj }
            }

            0xA0000001 {  # EnvironmentVariableDataBlock (TargetAnsi/TargetUnicode)
                # Offsets: TargetAnsi at +8 (260 bytes), TargetUnicode at +268 (520 bytes)
                $ansi  = [Text.Encoding]::Default.GetString($bytes, $pos + 8, 260) -split "`0" | Select-Object -First 1
                $uni   = [Text.Encoding]::Unicode.GetString($bytes, $pos + 268, 520) -split "`0" | Select-Object -First 1
                $blockObj = [PSCustomObject]@{
                    Type       = 'EnvironmentVariableDataBlock'
                    Offset     = $pos
                    BlockSize  = $blockSize
                    TargetAnsi = $ansi
                    TargetUnicode = $uni
                }
                if (-not $ExtraData.EnvironmentVariableDataBlock) { $ExtraData.EnvironmentVariableDataBlock = $blockObj }
            }

            0xA0000007 {  # IconEnvironmentDataBlock (Icon path ANSI/Unicode)
                $ansi  = [Text.Encoding]::Default.GetString($bytes, $pos + 8, 260) -split "`0" | Select-Object -First 1
                $uni   = [Text.Encoding]::Unicode.GetString($bytes, $pos + 268, 520) -split "`0" | Select-Object -First 1
                $blockObj = [PSCustomObject]@{
                    Type       = 'IconEnvironmentDataBlock'
                    Offset     = $pos
                    BlockSize  = $blockSize
                    IconPathAnsi = $ansi
                    IconPathUnicode = $uni
                }
                if (-not $ExtraData.IconEnvironmentDataBlock) { $ExtraData.IconEnvironmentDataBlock = $blockObj }
            }

            default {
                # Keep unknown block intact for later analysis
                $blockObj = [PSCustomObject]@{
                    Type      = ('Unknown (0x{0:X8})' -f $sig)
                    Offset    = $pos
                    BlockSize = $blockSize
                    RawHex    = [BitConverter]::ToString($blockBytes) -replace '-', ' '
                }
            }
        }

        # Add to AllBlocks for a complete view
        $ExtraData.AllBlocks += $blockObj
        $pos += $blockSize
    }

    # Advance parser for any further work
    $currentOffset = $pos

    # ---------------- Final Output ----------------
    $LnkAnalysis = [PSCustomObject]@{
        ShellLinkHeader      = $ShellLinkHeader
        LinkTargetIDList     = $LinkTargetIDList
        LinkInfo             = $LinkInfo
        StringData           = $StringData
        ExtraData            = $ExtraData
    }

    return $LnkAnalysis

}

# ---------------- Orchestration: enumerate Recent folders ----------------
$excludeNames = @('Public','Default','Default User','All Users')

$allAnalyses = foreach ($profileDir in (Get-ChildItem -Path $UsersRoot -Directory -ErrorAction SilentlyContinue |
                                        Where-Object {
                                            $name = $_.Name
                                            -not ($excludeNames -contains $name) -and ($name -notlike 'Default*')
                                        })) {

    $recentPath = Join-Path $profileDir.FullName 'AppData\Roaming\Microsoft\Windows\Recent'
    if (-not (Test-Path $recentPath)) { continue }

    Get-ChildItem -Path $recentPath -Filter '*.lnk' -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object {
            Parse-LnkFile -LnkPath $_.FullName
        }
}


if ($NoHex) {
    $allAnalyses = Remove-HexFields -InputObject $allAnalyses
}

# Return the list/array of per-file objects to the pipeline
$allAnalyses | ConvertTo-Json -Depth 8
# Optionally persist:
# $allAnalyses | ConvertTo-Json -Depth 8 | Out-File "$env:TEMP\lnk_analysis_all.json" -Encoding UTF8
