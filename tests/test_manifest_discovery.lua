-- Exercise the filesystem scanner without sockets or a Steam installation.
local ffi = require('ffi')
local root = assert(arg[2])
local folder = root .. '/steamapps'
ffi.cdef'int mkdir(const char *, unsigned int);'
assert(ffi.C.mkdir(folder, 448) == 0)
local function write(path, content)
    local f = assert(io.open(path, 'wb'))
    assert(f:write(content))
    assert(f:close())
end
local vdf = folder .. '/libraryfolders.vdf'
local acf = folder .. '/appmanifest_42.acf'
local function library(apps)
    write(vdf, '"libraryfolders" { "0" { "path" "' .. root .. '" "apps" { ' .. apps .. ' } } }')
end
library('"42" "1"')
local reads, manifestReads, libraryReads, statCalls = 0, 0, 0, 0
local inode
local fileCalls = setmetatable({statx = function(fd, path, flags, mask, buf)
    statCalls = statCalls + 1
    local result = ffi.C.statx(fd, path, flags, mask, buf)
    if result == 0 and inode and path == acf then
        local st = ffi.cast('struct sls_rps_file_statx *', buf)
        st.stx_ino, st.stx_mtime.tv_nsec, st.stx_mtime.tv_sec = inode, 0, 1
    end
    return result
end}, {__index=function(_, key) return ffi.C[key] end})
local fixtureFfi = setmetatable({C=fileCalls}, {__index=ffi})
local env = setmetatable({
    require = function(name) if name == 'ffi' then return fixtureFfi end; return require(name) end,
    REMOTE_PLAY_SYNC_TEST_MODE = true,
    REMOTE_PLAY_SYNC_TEST_BACKEND = {
        settings = {steamRoot = root},
        capabilities = function() return {available=false} end,
        publish = function() return true end,
    },
    io = setmetatable({open = function(path, mode)
        if path == vdf then libraryReads = libraryReads + 1 end
        if path:match("appmanifest_%d+%.acf$") then manifestReads = manifestReads + 1 end
        if path == acf then reads = reads + 1 end
        return io.open(path, mode)
    end}, {__index=io})
}, {__index=_G})
local chunk = assert(loadfile(arg[1]))
setfenv(chunk, env)
chunk()
local api = env.RemotePlaySync.test
api.advanceSource(0)
local failures = {}
local function check(result, message)
    if not result then failures[#failures + 1] = message end
end
local initial = reads
api.advanceSource(5000)
check(reads == initial, 'unchanged missing manifest reopened')
write(acf, '"AppState" { "appid" "42" "StateFlags" "4" "name" "Fixture" }')
api.advanceSource(10000)
assert(api.discoverInstalled()[42].name == 'Fixture')
local warm = reads
api.advanceSource(15000)
assert(reads == warm)
library('')
api.advanceSource(20000)
assert(not api.discoverInstalled()[42])
library('"42" "1"')
api.advanceSource(25000)
check(reads == warm + 1, 'removed library job still cached')
assert(api.discoverInstalled()[42].name == 'Fixture')
inode = 9007199254740992ULL
api.advanceSource(30000)
inode = inode + 1ULL
write(acf, '"AppState" { "appid" "42" "StateFlags" "4" "name" "Changed" }')
api.advanceSource(35000)
check(api.discoverInstalled()[42].name == 'Changed', 'large inode lost precision')
assert(#failures == 0, table.concat(failures, ', '))
print('manifest discovery passed')

-- Reload in the same Lua state and repeat the reviewed 200-manifest workload.
local titles = {}
for id = 1, 200 do
    titles[id] = ('"%d" "1"'):format(id)
    write(('%s/appmanifest_%d.acf'):format(folder, id),
        ('"AppState" { "appid" "%d" "StateFlags" "4" "name" "Fixture %d" }'):format(id, id))
end
library(table.concat(titles, ' '))
inode = nil
chunk()
api = env.RemotePlaySync.test
manifestReads, libraryReads, statCalls = 0, 0, 0
local function scan(now)
    for i = 1, 26 do api.advanceSource(now) end
    return api.discoverInstalled()
end
for _, now in ipairs({0, 5000, 10000, 15000, 20000, 3620000}) do
    local entries = scan(now)
    for id = 1, 200 do assert(entries[id].name == 'Fixture ' .. id) end
end
assert(manifestReads == 200 and libraryReads == 1)
print(('6 scans of 200 manifests: %d manifest reads, %d library reads, %d metadata lookups')
    :format(manifestReads, libraryReads, statCalls))
assert(os.rename(acf, acf .. '.saved'))
local missing = scan(3625000)
assert(not missing[42] and missing[43])
assert(os.rename(acf .. '.saved', acf))
assert(scan(7230000)[42].name == 'Fixture 42')

-- Steam commits a zero-depot install with the FullyInstalled bit set.
-- It must disappear from installed metadata, even on a warm cache.
local generation = env.RemotePlaySync.generation
local function committed(size, depots)
    write(acf, ('"AppState" { "appid" "42" "StateFlags" "4" "name" "Fixture 42" ' ..
        '"SizeOnDisk" "%d" "BytesToDownload" "0" "BytesDownloaded" "0" "InstalledDepots" { %s } }')
        :format(size, depots))
end
committed(0, '')
assert(not scan(7240000)[42], 'empty install advertised as playable')
assert(env.RemotePlaySync.generation == generation + 1)
local afterEmpty = manifestReads
assert(not scan(7245000)[42] and manifestReads == afterEmpty)
committed(1234, '"43" { "size" "1234" }')
assert(scan(7250000)[42] and env.RemotePlaySync.generation == generation + 2)
print('zero-depot removal and completed install republished')

-- Steam writes a new ACF before it flushes libraryfolders.vdf. The directory
-- changes while all 200 existing app manifests and the index stay identical.
ffi.cdef'int usleep(unsigned int);'
ffi.C.usleep(20000)
local fresh = folder .. '/appmanifest_201.acf'
local beforeNew = manifestReads
write(fresh, '"AppState" { "appid" "201" "StateFlags" "4" "SizeOnDisk" "50" "name" "New" }')
assert(scan(7260000)[201], 'new installation missing until Steam restarts')
assert(manifestReads == beforeNew + 1, 'directory change invalidated unchanged manifests')
assert(os.remove(fresh))
assert(not scan(7270000)[201], 'removed installation still advertised')
print('install and uninstall detected before Steam flushes libraryfolders.vdf')
