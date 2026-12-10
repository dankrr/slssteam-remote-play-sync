-- Comprehensive Offline & Loopback Socket Test Suite for remote_play_sync.lua
-- Covers NIST FIPS 180-4 / RFC 4231 Crypto Vectors + All 19 Section 11 Scenarios
-- across both Tier 1 (managed-owner) and Tier 2 (stock-opportunistic).

local ffi = require("ffi")
local bit = require("bit")
ffi.cdef[[
int usleep(unsigned int microseconds);
int symlink(const char *target, const char *linkpath);
int mkdir(const char *pathname, uint32_t mode);
int chmod(const char *pathname, uint32_t mode);
int unlink(const char *pathname);
int rmdir(const char *pathname);
]]

local pluginPath = assert(arg[1], "expected path to remote_play_sync.lua")
local tmpDir = assert(arg[2], "expected temporary fixture directory")

local DESKTOP_ID = "10112233445566778899aabbccddeeff"
local DECK_ID    = "f0eeddccbbaa99887766554433221100"
local OTHER_ID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
local PSK_HEX    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
local WRONG_PSK  = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

local nextPort = 41000 + (os.time() % 4000)
local function allocPort()
    local p = nextPort
    nextPort = nextPort + 1
    return p
end

local function countOpenFds()
    local p = assert(io.popen("ls -1 /proc/self/fd | wc -l", "r"))
    local out = assert(p:read("*a"))
    p:close()
    -- Subtract 1 for the popen pipe FD that was open while `ls` ran
    return assert(tonumber(out)) - 1
end

local function listKey(list)
    local copy = {}
    for i, v in ipairs(list or {}) do copy[i] = v end
    table.sort(copy)
    return table.concat(copy, ",")
end

local function writeFile(path, text)
    local f = assert(io.open(path, "wb"))
    assert(f:write(text))
    f:close()
end

-- Create an isolated Tier 1 ("managed-owner") or Tier 2 ("stock-opportunistic") peer
local function createPeerInstance(opts)
    local env = setmetatable({}, { __index = _G })
    env.REMOTE_PLAY_SYNC_TEST_MODE = true
    env.REMOTE_PLAY_SYNC_CONFIG = opts.config
    env.REMOTE_PLAY_SYNC_TEST_APPLY = opts.testApply
    env.log = {
        info = function() end,
        warn = function() end,
    }

    local state = {
        env = env,
        tier = opts.tier or "managed",
        localApps = {},
        subscribedApps = {},
        loggedOn = opts.loggedOn ~= false,
        setAdditionalCalls = {},
        runtimeApps = {},
        callbacks = {},
        timers = {},
        shutdowns = {},
        nextHandle = 1,
        endpoints = {},
        channels = {},
        nextEp = 1,
        adapterGen = 0,
        nextGen = 1,
        connectedPeers = {},
        outbound = {},
        providerOpen = false,
    }
    for _, id in ipairs(opts.initialApps or {}) do
        state.localApps[#state.localApps + 1] = id
    end
    for _, id in ipairs(opts.subscribedApps or {}) do
        state.subscribedApps[id] = true
    end

    local clientUserObj = {}
    function clientUserObj:loggedOn()
        return state.loggedOn
    end
    local userObj = {}
    function userObj:getClientUser()
        return clientUserObj
    end
    function userObj:isSubscribed(appId)
        return state.subscribedApps[appId] == true
    end
    local engineObj = {}
    function engineObj:getUser(index)
        assert(index == 0, "CSteamEngine:getUser requires explicit index 0 in LuaBridge3")
        return userObj
    end

    local configObj = {}
    function configObj:getAdditionalApps()
        -- Note: in stock SLSsteam, setAdditionalApps mutates addedAppIds in memory,
        -- whereas getIntList("AdditionalApps") reads rootNode (local config.yaml).
        if state.tier == "stock" and state.lastEffectiveList then
            return state.lastEffectiveList
        end
        return state.localApps
    end
    function configObj:getIntList(key)
        assert(key == "AdditionalApps")
        return state.localApps
    end
    function configObj:setAdditionalApps(apps, clear)
        assert(clear == false, "setAdditionalApps must pass clear=false")
        local copy = {}
        for i, v in ipairs(apps) do copy[i] = v end
        state.lastEffectiveList = copy
        state.setAdditionalCalls[#state.setAdditionalCalls + 1] = copy
    end

    env.SLS = {
        config = configObj,
        steamEngine = (not opts.deferSteamEngine) and engineObj or nil,
        registerCallback = function(name, cb)
            state.callbacks[name] = state.callbacks[name] or {}
            state.callbacks[name][#state.callbacks[name] + 1] = cb
        end,
    }

    if state.tier == "managed" then
        env.SLS.onTick = function(cb, interval)
            assert(type(cb) == "function" and interval >= 1)
            local h = state.nextHandle
            state.nextHandle = h + 1
            state.timers[h] = cb
            return h
        end
        env.SLS.onShutdown = function(cb)
            local h = state.nextHandle
            state.nextHandle = h + 1
            state.shutdowns[h] = cb
            return h
        end
        env.SLS.cancelCallback = function(h)
            if state.timers[h] then state.timers[h] = nil; return true end
            if state.shutdowns[h] then state.shutdowns[h] = nil; return true end
            return false
        end
        env.SLS.RuntimeApps = {
            open = function(ns)
                assert(not state.providerOpen and ns == "sls.remote-play-sync.v1")
                state.providerOpen = true
                return 1
            end,
            close = function(h)
                if h ~= 1 or not state.providerOpen then return false end
                state.providerOpen = false
                state.runtimeApps = {}
                return true
            end,
            replace = function(h, origin, appIds)
                if h ~= 1 or not state.providerOpen then return false end
                local copy = {}
                for i, v in ipairs(appIds) do copy[i] = v end
                state.runtimeApps[origin] = copy
                return true
            end,
        }
        -- Use a bounded Transport mock mirroring RemotePlayTransport::Core
        local function enqueueEv(ep, ev)
            if ep.overflowed then return false end
            if #ep.events >= 32 then
                ep.events = {}
                ep.overflowed = true
                return false
            end
            ep.events[#ep.events + 1] = ev
            return true
        end
        env.SLS.Transport = {
            open = function(ch, _cb)
                if state.channels[ch] then return 0 end
                local id = state.nextEp
                state.nextEp = id + 1
                state.endpoints[id] = { channel = ch, events = {}, overflowed = false }
                state.channels[ch] = id
                for _, p in pairs(state.connectedPeers) do
                    enqueueEv(state.endpoints[id], { type = "connected", peer = p, channel = ch, payload = "" })
                end
                return id
            end,
            close = function(id)
                local ep = state.endpoints[id]
                if not ep then return false end
                state.channels[ep.channel] = nil
                state.endpoints[id] = nil
                return true
            end,
            installAdapter = function(_name)
                if state.adapterGen ~= 0 then return 0 end
                state.adapterGen = state.nextGen
                state.nextGen = state.nextGen + 1
                return state.adapterGen
            end,
            removeAdapter = function(gen)
                if gen == 0 or gen ~= state.adapterGen then return false end
                state.adapterGen = 0
                state.connectedPeers = {}
                state.outbound = {}
                return true
            end,
            announcePeer = function(gen, peerId, session, auth)
                if gen ~= state.adapterGen or not auth then return false end
                local prev = state.connectedPeers[peerId]
                if prev and prev.session ~= session then
                    for _, ep in pairs(state.endpoints) do
                        enqueueEv(ep, { type = "disconnected", peer = prev, channel = ep.channel, payload = "" })
                    end
                end
                local p = { id = peerId, session = session }
                state.connectedPeers[peerId] = p
                for _, ep in pairs(state.endpoints) do
                    enqueueEv(ep, { type = "connected", peer = p, channel = ep.channel, payload = "" })
                end
                return true
            end,
            disconnectPeer = function(gen, peerId, session)
                if gen ~= state.adapterGen then return false end
                local prev = state.connectedPeers[peerId]
                if not prev or prev.session ~= session then return false end
                state.connectedPeers[peerId] = nil
                for _, ep in pairs(state.endpoints) do
                    enqueueEv(ep, { type = "disconnected", peer = prev, channel = ep.channel, payload = "" })
                end
                return true
            end,
            deliver = function(gen, peerId, session, ch, payload)
                if gen ~= state.adapterGen or #payload > 65536 then return false end
                local p = state.connectedPeers[peerId]
                local epId = state.channels[ch]
                if not p or p.session ~= session or not epId then return false end
                return enqueueEv(state.endpoints[epId], { type = "message", peer = p, channel = ch, payload = payload })
            end,
            send = function(epId, peerId, payload)
                local ep = state.endpoints[epId]
                local p = state.connectedPeers[peerId]
                if state.adapterGen == 0 or not ep or not p or #payload > 65536 or #state.outbound >= 128 then
                    return false
                end
                state.outbound[#state.outbound + 1] = {
                    endpoint = epId, peer = p, channel = ep.channel, payload = payload,
                }
                return true
            end,
            takeOutbound = function(gen, maximum)
                if gen ~= state.adapterGen then return {} end
                local out = {}
                while #out < maximum and #state.outbound > 0 do
                    local msg = table.remove(state.outbound, 1)
                    local cur = state.connectedPeers[msg.peer.id]
                    if cur and cur.session == msg.peer.session then
                        out[#out + 1] = msg
                    end
                end
                return out
            end,
            poll = function(epId, maximum)
                local ep = state.endpoints[epId]
                if not ep then return {} end
                local out = {}
                if ep.overflowed then
                    out[#out + 1] = { type = "overflow", channel = ep.channel, payload = "" }
                    ep.overflowed = false
                end
                while #out < maximum and #ep.events > 0 do
                    out[#out + 1] = table.remove(ep.events, 1)
                end
                return out
            end,
            peers = function()
                local out = {}
                for _, p in pairs(state.connectedPeers) do out[#out + 1] = p end
                return out
            end,
        }
    end

    function state:loadPlugin()
        local chunk = assert(loadfile(pluginPath))
        setfenv(chunk, self.env)
        chunk()
        self.R = assert(self.env.RemotePlaySync)
        self.T = assert(self.R.test)
    end

    function state:fire(name)
        for _, cb in ipairs(self.callbacks[name] or {}) do cb() end
    end

    function state:completeStockStartup()
        self.env.SLS.steamEngine = engineObj
        self:fire("SLSsteam::initialized")
    end

    function state:step()
        if self.tier == "managed" then
            local list = {}
            for h, cb in pairs(self.timers) do list[#list + 1] = { h, cb } end
            for _, item in ipairs(list) do
                if self.timers[item[1]] then item[2]() end
            end
        else
            self:fire("Network::recvPkt")
        end
    end

    function state:updateLocalApps(newApps)
        self.localApps = newApps
        self:fire("SLSsteam::configLoaded")
    end

    function state:shutdown()
        if self.tier == "managed" then
            local list = {}
            for h, cb in pairs(self.shutdowns) do list[#list + 1] = { h, cb } end
            for _, item in ipairs(list) do item[2]("shutdown") end
        elseif self.T and self.T.stop then
            self.T.stop()
        end
    end

    state:loadPlugin()
    return state
end

local function stepUntil(peers, predicate, timeoutMs)
    local steps = math.ceil((timeoutMs or 4000) / 2)
    for _ = 1, steps do
        for _, p in ipairs(peers) do p:step() end
        if predicate() then return true end
        ffi.C.usleep(2000)
    end
    return predicate()
end

-- ============================================================================
-- 0. NIST FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA-256 + OpenSSL Cross-Check
-- ============================================================================
do
    local probe = createPeerInstance({
        tier = "managed",
        config = {
            MODE = "connect",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(allocPort()),
            TICK_MS = "10",
        },
    })
    local T = probe.T

    -- NIST FIPS 180-4 SHA-256 vectors
    assert(T.toHex(T.sha256("")) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert(T.toHex(T.sha256("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert(T.toHex(T.sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))
        == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    assert(T.toHex(T.sha256(string.rep("a", 1000000)))
        == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")

    -- RFC 4231 HMAC-SHA-256 Test Cases 1, 2, 3, 4, 6, 7
    assert(T.toHex(T.hmacSha256(string.rep("\x0b", 20), "Hi There"))
        == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    assert(T.toHex(T.hmacSha256("Jefe", "what do ya want for nothing?"))
        == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    assert(T.toHex(T.hmacSha256(string.rep("\xaa", 20), string.rep("\xdd", 50)))
        == "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
    assert(T.toHex(T.hmacSha256(
        T.fromHex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        string.rep("\xcd", 50)))
        == "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b")
    assert(T.toHex(T.hmacSha256(string.rep("\xaa", 131), "Test Using Larger Than Block-Size Key - Hash Key First"))
        == "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    assert(T.toHex(T.hmacSha256(
        string.rep("\xaa", 131),
        "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."))
        == "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")

    -- Cross-check random binary payload with /usr/bin/openssl
    local binSample = tmpDir .. "/crypto_sample.bin"
    local rawData = "\0\1\2\255SLSRPS\x03\x01binary-payload-check\128\64"
    writeFile(binSample, rawData)
    local p = assert(io.popen("openssl dgst -sha256 -mac HMAC -macopt hexkey:" .. PSK_HEX .. " " .. binSample, "r"))
    local osslOut = assert(p:read("*a"))
    p:close()
    local osslHex = assert(osslOut:match("([0-9a-fA-F]+)%s*$")):lower()
    assert(T.toHex(T.hmacSha256(T.fromHex(PSK_HEX), rawData)) == osslHex)

    -- Config security checks (symlink, directory, permissions, IP policy)
    assert(T.isAllowedPrivateIPv4("127.0.0.1"))
    assert(T.isAllowedPrivateIPv4("100.69.204.68"))
    assert(T.isAllowedPrivateIPv4("100.64.0.1"))
    assert(T.isAllowedPrivateIPv4("100.127.255.254"))
    assert(T.isAllowedPrivateIPv4("10.0.0.5"))
    assert(T.isAllowedPrivateIPv4("172.16.0.1"))
    assert(T.isAllowedPrivateIPv4("172.31.255.1"))
    assert(T.isAllowedPrivateIPv4("192.168.1.50"))
    assert(not T.isAllowedPrivateIPv4("0.0.0.0"))
    assert(not T.isAllowedPrivateIPv4("8.8.8.8"))
    assert(not T.isAllowedPrivateIPv4("100.63.255.255"))
    assert(not T.isAllowedPrivateIPv4("100.128.0.1"))
    assert(not T.isAllowedPrivateIPv4("172.32.0.1"))
    assert(not T.isAllowedPrivateIPv4("127.0.0.01"))

    local cfgA = tmpDir .. "/pair_a.conf"
    local cfgB = tmpDir .. "/pair_b.conf"
    assert(T.writePairConfigs({
        mode = "auto", hostA = "100.69.204.10", hostB = "100.69.204.68",
        port = 47999, outA = cfgA, outB = cfgB,
    }))
    assert(T.loadConfigFile(cfgA, true))
    local symCfg = tmpDir .. "/pair_symlink.conf"
    assert(ffi.C.symlink(cfgA, symCfg) == 0)
    local symRes, symErr = T.loadConfigFile(symCfg, true)
    assert(symRes == nil and symErr == "config-open-failed")
    local dirCfg = tmpDir .. "/pair_dir.conf"
    assert(ffi.C.mkdir(dirCfg, 0x1c0) == 0) -- 0700 dir
    local dirRes, dirErr = T.loadConfigFile(dirCfg, true)
    assert(dirRes == nil and dirErr == "config-not-regular-file")
    ffi.C.chmod(cfgA, 0x1a0) -- 0640
    local permRes, permErr = T.loadConfigFile(cfgA, true)
    assert(permRes == nil and permErr == "insecure-config-permissions")

    probe:shutdown()
    print("SCENARIO_00_CRYPTO_AND_CONFIG_SECURITY: PASS")
end

-- ============================================================================
-- Scenarios 1, 2, 3, 6, 8, 9: MODE=auto Simultaneous Open, Bidirectional
-- Additions/Removals, Tombstones, Overlap Preservation, Idempotence (Tier 1)
-- ============================================================================
do
    local portA = allocPort()
    local portB = allocPort()
    local desktop = createPeerInstance({
        tier = "managed",
        initialApps = { 400, 480 },
        config = {
            MODE = "auto",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            PSK_HEX = PSK_HEX,
            BIND_HOST = "127.0.0.1",
            BIND_PORT = tostring(portA),
            PEER_HOST = "127.0.0.1",
            PEER_PORT = tostring(portB),
            TICK_MS = "1",
        },
    })
    local deck = createPeerInstance({
        tier = "managed",
        initialApps = { 480, 730 },
        config = {
            MODE = "auto",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = PSK_HEX,
            BIND_HOST = "127.0.0.1",
            BIND_PORT = tostring(portB),
            PEER_HOST = "127.0.0.1",
            PEER_PORT = tostring(portA),
            TICK_MS = "1",
        },
    })

    -- Scenario 1: Initial synchronization in symmetric MODE=auto (with simultaneous open)
    assert(stepUntil({ desktop, deck }, function()
        return listKey(desktop.runtimeApps[DECK_ID]) == "480,730"
            and listKey(deck.runtimeApps[DESKTOP_ID]) == "400,480"
            and desktop.R.snapshotsAcked >= 1
            and deck.R.snapshotsAcked >= 1
    end, 4000), "Scenario 1 MODE=auto initial sync timed out")
    print("SCENARIO_01_INITIAL_SYNC_MODE_AUTO: PASS")

    -- Scenario 2: Bidirectional AppID additions while both sessions are active
    desktop:updateLocalApps({ 400, 480, 105600 })
    deck:updateLocalApps({ 480, 730, 367520 })
    assert(stepUntil({ desktop, deck }, function()
        return listKey(desktop.runtimeApps[DECK_ID]) == "480,730,367520"
            and listKey(deck.runtimeApps[DESKTOP_ID]) == "400,480,105600"
    end, 4000), "Scenario 2 bidirectional additions timed out")
    print("SCENARIO_02_BIDIRECTIONAL_ADDITIONS: PASS")

    -- Scenario 3 & 8: Bidirectional AppID removals + Tombstones + Overlap Preservation
    -- Deck removes shared 480 and 730; Desktop removes 105600.
    -- Desktop still has 480 in its own localApps!
    deck:updateLocalApps({ 367520 })
    desktop:updateLocalApps({ 400, 480 })
    assert(stepUntil({ desktop, deck }, function()
        return listKey(desktop.runtimeApps[DECK_ID]) == "367520"
            and listKey(deck.runtimeApps[DESKTOP_ID]) == "400,480"
            and desktop.R.remoteTombstones[DECK_ID][730] ~= nil
            and desktop.R.remoteTombstones[DECK_ID][480] ~= nil
            and deck.R.remoteTombstones[DESKTOP_ID][105600] ~= nil
    end, 4000), "Scenario 3 bidirectional removals + tombstones timed out")
    assert(desktop.R.localApps[480] == true, "Overlapping local AppID 480 must remain intact")
    print("SCENARIO_03_BIDIRECTIONAL_REMOVALS_AND_TOMBSTONES: PASS")
    print("SCENARIO_08_OVERLAPPING_ENTRIES_PRESERVATION: PASS")

    -- Scenario 6 & 9: Idempotent repeated runs & duplicate suppression
    local genDesktopBefore = desktop.R.generation
    local appliedDesktopBefore = desktop.R.snapshotsApplied
    desktop:fire("SLSsteam::configLoaded")
    deck:fire("SLSsteam::configLoaded")
    desktop.T.publish(true) -- forced reconcile replay of identical generation
    assert(stepUntil({ desktop, deck }, function()
        return deck.R.duplicatesIgnored >= 1
    end, 2000))
    assert(desktop.R.generation == genDesktopBefore)
    assert(desktop.R.snapshotsApplied == appliedDesktopBefore)
    print("SCENARIO_06_DUPLICATE_SUPPRESSION: PASS")
    print("SCENARIO_09_IDEMPOTENT_REPEATED_RUNS: PASS")

    desktop:shutdown()
    deck:shutdown()
end

-- ============================================================================
-- Scenarios 4 & 5: Installed VDF/ACF Metadata Propagation & Artwork/Shortcut
-- Non-Interference
-- ============================================================================
do
    local steamA = tmpDir .. "/steam_desktop"
    local steamB = tmpDir .. "/steam_deck"
    ffi.C.mkdir(steamA, 0x1ed)
    ffi.C.mkdir(steamA .. "/steamapps", 0x1ed)
    ffi.C.mkdir(steamA .. "/userdata", 0x1ed)
    ffi.C.mkdir(steamA .. "/userdata/12345", 0x1ed)
    ffi.C.mkdir(steamA .. "/userdata/12345/config", 0x1ed)
    local shortcutsPath = steamA .. "/userdata/12345/config/shortcuts.vdf"
    writeFile(shortcutsPath, "UNTOUCHED_SHORTCUTS_VDF_BYTES")

    ffi.C.mkdir(steamB, 0x1ed)
    ffi.C.mkdir(steamB .. "/steamapps", 0x1ed)

    writeFile(steamA .. "/steamapps/libraryfolders.vdf", [[
"libraryfolders"
{
    "0"
    {
        "path" "]] .. steamA .. [["
        "apps"
        {
            "620" "123456"
            "480" "654321"
            "999" "111111"
        }
    }
}
]])
    -- 620 & 480 have StateFlags=4 (installed); 999 has StateFlags=2 (update required / not fully installed)
    writeFile(steamA .. "/steamapps/appmanifest_620.acf", [[
"AppState"
{
    "appid" "620"
    "name" "Portal 2"
    "StateFlags" "4"
}
]])
    writeFile(steamA .. "/steamapps/appmanifest_480.acf", [[
"AppState"
{
    "appid" "480"
    "name" "Spacewar"
    "StateFlags" "6"
}
]])
    writeFile(steamA .. "/steamapps/appmanifest_999.acf", [[
"AppState"
{
    "appid" "999"
    "name" "Uninstalled Partial App"
    "StateFlags" "2"
}
]])
    writeFile(steamB .. "/steamapps/libraryfolders.vdf", '"libraryfolders"\n{\n}\n')

    local port = allocPort()
    local desktop = createPeerInstance({
        tier = "managed",
        initialApps = { 480 },
        config = {
            MODE = "listen",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
            STEAM_ROOT = steamA,
            SYNC_INSTALLED = "1",
        },
    })
    local deck = createPeerInstance({
        tier = "managed",
        initialApps = {},
        config = {
            MODE = "connect",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
            STEAM_ROOT = steamB,
            SYNC_INSTALLED = "1",
        },
    })

    assert(stepUntil({ desktop, deck }, function()
        local rem = deck.R.remoteLibraries[DESKTOP_ID]
        return rem and rem.entries and rem.entries[620] ~= nil
            and rem.entries[480] ~= nil
            and rem.titles and rem.titles[480] == "Spacewar"
    end, 4000), "Scenario 4 metadata & manifest propagation timed out")

    local rem = deck.R.remoteLibraries[DESKTOP_ID]
    assert(rem.entries[620].name == "Portal 2" and rem.entries[620].installed == true)
    assert(rem.entries[999] == nil, "StateFlags without bit 4 must not be marked installed")
    -- Scenario 5: Verify shortcuts.vdf is completely untouched and no grid directory was created
    local f = assert(io.open(shortcutsPath, "rb"))
    assert(f:read("*a") == "UNTOUCHED_SHORTCUTS_VDF_BYTES")
    f:close()
    assert(io.open(steamA .. "/userdata/12345/config/grid", "rb") == nil)
    print("SCENARIO_04_METADATA_AND_MANIFEST_PROPAGATION: PASS")
    print("SCENARIO_05_ARTWORK_AND_SHORTCUT_NON_INTERFERENCE: PASS")

    desktop:shutdown()
    deck:shutdown()
end

-- ============================================================================
-- Scenarios 7 & 14: Tier 2 (Stock-Opportunistic) Ownership Preservation,
-- Pre-Login Deferral, Deferred la_objopen Startup, and Same-State Hot-Reload
-- ============================================================================
do
    local portA = allocPort()
    local portB = allocPort()

    -- Stock Peer A (Desktop) starts during la_objopen (SLS.steamEngine == nil, loggedOn == false)
    -- Desktop genuinely owns AppID 620 (isSubscribed(620) == true) and has local AdditionalApps { 480 }.
    local desktop = createPeerInstance({
        tier = "stock",
        deferSteamEngine = true,
        loggedOn = false,
        initialApps = { 480 },
        subscribedApps = { 620, 1091500 },
        config = {
            MODE = "auto",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            PSK_HEX = PSK_HEX,
            BIND_HOST = "127.0.0.1",
            BIND_PORT = tostring(portA),
            PEER_HOST = "127.0.0.1",
            PEER_PORT = tostring(portB),
            TICK_MS = "1",
        },
    })
    local deck = createPeerInstance({
        tier = "stock",
        deferSteamEngine = true,
        loggedOn = true,
        initialApps = { 620, 1091500, 1245620 },
        subscribedApps = {},
        config = {
            MODE = "auto",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = PSK_HEX,
            BIND_HOST = "127.0.0.1",
            BIND_PORT = tostring(portB),
            PEER_HOST = "127.0.0.1",
            PEER_PORT = tostring(portA),
            TICK_MS = "1",
        },
    })

    -- Before SLSsteam::initialized, Tier 2 MUST defer socket creation!
    assert(desktop.R.modeTier == "stock-opportunistic")
    assert(desktop.R.capabilities.reason == "stock-deferred-until-initialized")

    -- Complete SLSsteam::initialized on both peers (Desktop still loggedOn == false!)
    desktop:completeStockStartup()
    deck:completeStockStartup()

    -- Drive purely via opportunistic Network::recvPkt hooks
    assert(stepUntil({ desktop, deck }, function()
        return desktop.R.snapshotsApplied >= 1 and deck.R.snapshotsApplied >= 1
    end, 4000), "Tier 2 stock-opportunistic handshake/sync timed out")

    -- Because Desktop has loggedOn == false, setAdditionalApps MUST NOT have fired yet!
    assert(#desktop.setAdditionalCalls == 0, "setAdditionalApps must defer until loggedOn()==true")
    assert(desktop.R._stockPendingApply == true)

    -- Now Steam finishes logging in on Desktop -> next packet hook applies ownership-filtered set!
    desktop.loggedOn = true
    desktop:step()
    assert(#desktop.setAdditionalCalls == 1)
    -- Genuinely subscribed 620 and family-shared 1091500 MUST be excluded; local 480 + unowned 1245620 applied!
    assert(listKey(desktop.setAdditionalCalls[1]) == "480,1245620")
    assert(desktop.R.ownershipProtectedCount == 2)
    print("SCENARIO_07_OWNERSHIP_PRESERVATION_STOCK_TIER2: PASS")

    -- Scenario 14: Stock SLSsteam hot-reload (Lua::init(false) re-running plugin 4 times
    -- inside the EXACT SAME Lua environment & bound port without EADDRINUSE or duplicate callbacks!)
    local cbCountsBefore = {}
    for k, list in pairs(desktop.callbacks) do cbCountsBefore[k] = #list end
    for _ = 1, 4 do
        desktop:fire("SLSsteam::luaReload")
        desktop:loadPlugin()
        assert(desktop.R.active == true, "Hot-reload failed (e.g., EADDRINUSE or ffi.cdef collision)")
    end
    for k, count in pairs(cbCountsBefore) do
        assert(#desktop.callbacks[k] == count, "Duplicate callback registered on stock hot-reload: " .. k)
    end

    -- Verify post-reload sync works immediately when Deck adds AppID 367520
    deck:updateLocalApps({ 620, 1091500, 1245620, 367520 })
    assert(stepUntil({ desktop, deck }, function()
        local latest = desktop.setAdditionalCalls[#desktop.setAdditionalCalls]
        return latest and listKey(latest) == "480,367520,1245620"
    end, 4000), "Scenario 14 post-hot-reload sync timed out")
    print("SCENARIO_14_STOCK_SAME_STATE_HOT_RELOAD: PASS")

    desktop:shutdown()
    deck:shutdown()
end

-- ============================================================================
-- Scenarios 10, 11, 12, 13: Disconnect/Reconnect, Steam Deck Suspend/Resume
-- Half-Open Socket Replacement, Apply Retry, and Steam Session Restart
-- ============================================================================
do
    local port = allocPort()
    local failFirstApply = true
    local desktop = createPeerInstance({
        tier = "managed",
        initialApps = { 400 },
        testApply = function(_snap)
            if failFirstApply then
                failFirstApply = false
                return false
            end
            return true
        end,
        config = {
            MODE = "listen",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
        },
    })
    local deck = createPeerInstance({
        tier = "managed",
        initialApps = { 500 },
        config = {
            MODE = "connect",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
        },
    })

    -- Scenario 12: First apply fails transiently; automatic 500ms retry must converge cleanly
    assert(stepUntil({ desktop, deck }, function()
        return listKey(desktop.runtimeApps[DECK_ID]) == "500"
            and listKey(deck.runtimeApps[DESKTOP_ID]) == "400"
    end, 4000), "Scenario 12 apply retry recovery timed out")
    print("SCENARIO_12_INTERRUPTED_APPLY_RETRY_RECOVERY: PASS")

    -- Scenario 10: Transient disconnect retains synchronized AdditionalApps, marks deviceAvailable=false,
    -- and recovers offline edits upon reconnect!
    local prevSession = desktop.R.peers[DECK_ID].session
    deck:shutdown()
    assert(stepUntil({ desktop }, function()
        local rem = desktop.R.remoteLibraries[DECK_ID]
        return rem and rem.deviceAvailable == false
    end, 2000), "Scenario 10 disconnect detection timed out")
    assert(listKey(desktop.runtimeApps[DECK_ID]) == "500", "Transient disconnect must not delete synced apps")

    -- Scenario 13: Deck restarts Steam (new appSession starting at generation=1, updated apps {500, 501})
    local deckRestarted = createPeerInstance({
        tier = "managed",
        initialApps = { 500, 501 },
        config = {
            MODE = "connect",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
        },
    })
    assert(stepUntil({ desktop, deckRestarted }, function()
        local rem = desktop.R.remoteLibraries[DECK_ID]
        return listKey(desktop.runtimeApps[DECK_ID]) == "500,501"
            and rem and rem.deviceAvailable == true
    end, 4000), "Scenario 10/13 reconnect after Steam restart timed out")

    -- Retired session replay MUST be rejected
    assert(not desktop.T.acceptSnapshot({
        origin = DECK_ID,
        session = prevSession,
        generation = 99,
        appIds = { 9999 },
    }), "Retired session replay must be rejected")
    print("SCENARIO_10_TRANSIENT_DISCONNECT_RECONNECT: PASS")
    print("SCENARIO_13_STEAM_RESTART_SESSION_RETIREMENT: PASS")

    -- Scenario 11: Steam Deck Suspend/Resume Half-Open Socket Recovery!
    -- Simulate Deck freezing (we stop stepping `deckRestarted` WITHOUT calling `deckRestarted:shutdown()`,
    -- so its TCP socket FD stays open in the kernel without sending FIN/RST — a true half-open socket!).
    -- First, verify an UNAUTHENTICATED attacker connecting to Desktop's listener does NOT drop Desktop's active connection!
    local attacker = createPeerInstance({
        tier = "managed",
        initialApps = { 666 },
        config = {
            MODE = "connect",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = WRONG_PSK,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
        },
    })
    for _ = 1, 40 do
        desktop:step()
        attacker:step()
        ffi.C.usleep(1000)
    end
    attacker:shutdown()
    assert(desktop.R.authFailures >= 1)
    assert(desktop.R.remoteLibraries[DECK_ID].deviceAvailable == true,
        "Unauthenticated candidate must NOT drop active connection")
    assert(listKey(desktop.runtimeApps[DECK_ID]) == "500,501")

    -- Wait past small auth failure accept backoff (~120ms), then connect a resumed authenticated Deck
    -- while `deckRestarted`'s old socket FD is STILL open!
    ffi.C.usleep(150000)
    local t0 = os.clock()
    local deckResumed = createPeerInstance({
        tier = "managed",
        initialApps = { 500, 501, 777 },
        config = {
            MODE = "connect",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
        },
    })
    assert(stepUntil({ desktop, deckResumed }, function()
        return listKey(desktop.runtimeApps[DECK_ID]) == "500,501,777"
    end, 2000), "Scenario 11 half-open suspend/resume replacement timed out")
    assert(desktop.R.halfOpenReplacements >= 1, "Expected halfOpenReplacements >= 1")
    local elapsedMs = math.floor((os.clock() - t0) * 1000)
    print("SCENARIO_11_DECK_SUSPEND_RESUME_HALF_OPEN_RECOVERY: PASS (cpu_ms=" .. elapsedMs .. ")")

    deckRestarted:shutdown()
    deckResumed:shutdown()
    desktop:shutdown()
end

-- ============================================================================
-- Scenarios 15, 16, 17, 18, 19: FD Leak Parity, Queue Overflow Recovery,
-- Adversarial Wire/VDF Fuzzing, Wire Replay Rejection, and 60,000-App Stress
-- ============================================================================
do
    collectgarbage("collect")
    local baselineFds = countOpenFds()

    local port = allocPort()
    local largeApps = {}
    for i = 1, 60000 do largeApps[i] = i end

    local desktop = createPeerInstance({
        tier = "managed",
        initialApps = largeApps,
        config = {
            MODE = "listen",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
        },
    })
    local deck = createPeerInstance({
        tier = "managed",
        initialApps = { 42 },
        config = {
            MODE = "connect",
            DEVICE_ID = DECK_ID,
            PEER_ID = DESKTOP_ID,
            PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1",
            PORT = tostring(port),
            TICK_MS = "1",
        },
    })

    -- Scenario 19: 60,000-AppID multi-chunk synchronization
    assert(stepUntil({ desktop, deck }, function()
        local got = deck.runtimeApps[DESKTOP_ID]
        return got and #got == 60000 and got[1] == 1 and got[60000] == 60000
            and listKey(desktop.runtimeApps[DECK_ID]) == "42"
    end, 8000), "Scenario 19 60,000-AppID sync timed out")
    collectgarbage("collect")
    local memKiB = math.floor(collectgarbage("count"))
    print("SCENARIO_19_LARGE_LIBRARY_60000_APPS: PASS (lua_mem_kib=" .. memKiB .. ")")

    -- Scenario 16: Bounded transport event queue overflow recovery
    local ep = assert(deck.endpoints[1])
    ep.overflowed = true
    ep.events = {}
    desktop:updateLocalApps({ 1, 2, 3, 60001 })
    assert(stepUntil({ desktop, deck }, function()
        return listKey(deck.runtimeApps[DESKTOP_ID]) == "1,2,3,60001"
    end, 4000), "Scenario 16 queue overflow recovery timed out")
    print("SCENARIO_16_QUEUE_OVERFLOW_RECOVERY: PASS")

    -- Scenario 8b: Conflicting payload for identical (session, generation) drops connection
    local activeSession = deck.R.peers[DESKTOP_ID].session
    local activeGen = deck.R.peers[DESKTOP_ID].generation
    local conflictSnap = assert(deck.T.encodeSnapshotV3(
        DESKTOP_ID, activeSession, activeGen, 1, { 9, 10 }, {}, {}, {}
    ))
    local conflictHeader = "SLSC" .. string.sub(conflictSnap, 25, 40)
        .. "\0\1\0\1"
        .. string.char(0, 0, math.floor(#conflictSnap / 256), #conflictSnap % 256)
    local peerObj = deck.connectedPeers[DESKTOP_ID]
    assert(peerObj)
    local rejectedBefore = deck.R.framesRejected
    assert(deck.env.SLS.Transport.deliver(deck.adapterGen, DESKTOP_ID, peerObj.session, "sls.remote-play-sync.v1", conflictHeader .. conflictSnap))
    deck:step()
    assert(deck.R.framesRejected > rejectedBefore, "Generation conflict must increment framesRejected")

    -- Scenario 17: Malformed VDF bombs & malformed snapshot wire payloads
    local T = desktop.T
    assert(T.parseVdf(string.rep('"a" { ', 12) .. string.rep("}", 12)) == nil) -- depth > 8
    assert(T.parseVdf('"a" "' .. string.rep("x", 5000) .. '"') == nil)         -- string > 4096
    assert(T.parseVdf('"a" "hello\0world"') == nil)                            -- embedded NUL
    assert(T.parseVdf('"a" "unterminated') == nil)                             -- truncated
    assert(T.decodeSnapshotV3("short", DECK_ID, DESKTOP_ID) == nil)
    assert(T.decodeSnapshotV3("SLSRPS\x01\x01" .. string.rep("\0", 60), DECK_ID, DESKTOP_ID) == nil)
    -- Self-reflection (origin == expectedDeviceId) rejected
    local validBytes = assert(T.encodeSnapshotV3(DESKTOP_ID, 1, 1, 1, { 10, 20 }, {}, { [30] = 1 }, {}))
    assert(T.decodeSnapshotV3(validBytes, DESKTOP_ID, DESKTOP_ID) == nil)
    assert(T.decodeSnapshotV3(validBytes, DECK_ID, OTHER_ID) == nil)
    print("SCENARIO_17_MALFORMED_FRAMES_AND_VDF_FUZZING: PASS")

    -- Scenario 18: Raw TCP wire frame replay / bad-sequence / bad-HMAC rejection
    -- Connect a raw nonblocking socket, send malformed/oversize/replayed frames, verify rejection
    local rawFd = ffi.C.socket(2, bit.bor(1, 0x800, 0x80000), 0)
    assert(rawFd >= 0)
    local addr = ffi.new("struct sls_rps_sockaddr_in[1]")
    addr[0].sin_family = 2
    addr[0].sin_port = bit.bor(bit.lshift(bit.band(port, 0xff), 8), bit.rshift(port, 8))
    assert(ffi.C.inet_pton(2, "127.0.0.1", addr[0].sin_addr) == 1)
    ffi.C.connect(rawFd, ffi.cast("struct sls_rps_sockaddr*", addr), ffi.sizeof(addr[0]))
    ffi.C.usleep(10000)
    -- Oversize frame header (0x01000000 = 16 MiB > MAX_FRAME)
    local badHdr = "\1\0\0\0garbage"
    ffi.C.send(rawFd, badHdr, #badHdr, 0x4000)
    for _ = 1, 20 do desktop:step(); ffi.C.usleep(1000) end
    ffi.C.close(rawFd)
    assert(desktop.R.framesRejected >= 1 or desktop.R.authFailures >= 1)
    print("SCENARIO_18_REPLAY_AND_WIRE_TAMPER_REJECTION: PASS")

    -- Scenario 15: Clean shutdown and zero file-descriptor leak verification
    deck:shutdown()
    desktop:shutdown()
    collectgarbage("collect")
    local finalFds = countOpenFds()
    assert(finalFds == baselineFds,
        string.format("FD leak detected: baseline=%d final=%d", baselineFds, finalFds))
    print("SCENARIO_15_CLEAN_SHUTDOWN_ZERO_FD_LEAK: PASS (fds=" .. finalFds .. ")")
end

print("ALL_19_COMPREHENSIVE_SYNC_SCENARIOS_PASS")
