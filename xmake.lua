set_xmakever("3.0.0")
set_runtimes(is_mode("debug") and "MDd" or "MD")

option("commonlib_path")
    set_default(os.getenv("COMMONLIBSSE_NG_PATH") or "extern/CommonLibSSE-NG")
    set_description("Path to the CommonLibSSE-NG checkout")
    set_showmenu(true)
option_end()

-- Demand() trampolines require CommonLib's Xbyak integration.
set_config("skse_xbyak", true)
includes(path.join(get_config("commonlib_path") or os.getenv("COMMONLIBSSE_NG_PATH") or
    "extern/CommonLibSSE-NG", "xmake.lua"))

set_project("CrashLogger")
set_version("1.29.5")
set_defaultmode("releasedbg")
set_languages("c++23")
set_plat("windows")
set_arch("x64")
add_rules("mode.debug", "mode.release", "mode.releasedbg")
add_repositories("crashlogger-repo xmake/repository")
add_requires("boost 1.90.0", {configs = {stacktrace = true}})
add_requires("fmt 12.1.0", "frozen 1.2.0", "magic_enum 0.9.7", "zydis 4.1.1")
add_requires("infoware 2023.04.12", {configs = {d3d = true}})
add_requires("clib-util", "vmaware")

target("SymbolFormattingTests")
    set_kind("binary")
    set_default(false)
    add_files("tools/symbol-formatting/test.cpp")
    add_includedirs("src")
    add_syslinks("dbghelp")
    add_cxxflags("/EHsc", "/Zc:preprocessor")
target_end()

target("NativeCrashTests")
    set_kind("binary")
    set_default(false)
    add_files("tools/native-crash/test.cpp")
    add_cxxflags("/EHsc", "/Zc:preprocessor")
    set_symbols("debug")
    if not is_mode("debug") then
        set_policy("build.optimization.lto", true)
    end
target_end()

target("ReportFilesTests")
    set_kind("binary")
    set_default(false)
    add_files("tools/dumpwriter/test_report_files.cpp")
    add_includedirs("src")
    add_cxxflags("/EHsc", "/Zc:preprocessor")
target_end()

target("MemorySelectionTests")
    set_kind("binary")
    set_default(false)
    add_files("tools/dumpwriter/test_memory_selection.cpp")
    add_includedirs("tools/dumpwriter")
    add_cxxflags("/EHsc", "/Zc:preprocessor")
target_end()

target("MemoryInvestigationTests")
    set_kind("binary")
    set_default(false)
    add_files("tools/dumpwriter/test_investigation.cpp")
    add_cxxflags("/EHsc", "/Zc:preprocessor", "/GR")
target_end()

target("CrashLoggerDumpWriter")
    set_kind("binary")
    add_files("tools/dumpwriter/main.cpp")
    add_syslinks("dbghelp")
    add_cxxflags("/EHsc", "/Zc:preprocessor")
    set_symbols("debug")
target_end()

target("CrashLogger")
    add_deps("CrashLoggerDumpWriter", {inherit = false})
    add_installfiles("$(builddir)/$(plat)/$(arch)/$(mode)/CrashLoggerDumpWriter.exe", {prefixdir = "SKSE/Plugins"})
    add_rules("commonlibsse-ng.plugin", {
        name = "CrashLogger",
        description = "SKSE/SKSEVR plugin that generates crash logs when the game Just Works."
    })
    set_license("GPL-3.0-or-later")
    set_pcxxheader("src/PCH.h")
    add_files("src/**.cpp")
    add_headerfiles("src/**.h")
    add_includedirs("src")
    -- Select the original Stacktrace backend; xrepo also offers noop/windbg variants.
    add_packages("boost", {links = {"libboost_stacktrace_basic"}})
    add_packages("fmt", "frozen", "magic_enum", "zydis", "infoware", "clib-util", "vmaware")
    add_defines("UNICODE", "_UNICODE", "NOMINMAX", "_AMD64_", "WIN32_LEAN_AND_MEAN")
    add_cxxflags("/EHa", "/permissive-", "/Zc:preprocessor", {force = true})
    set_symbols("debug")
    if not is_mode("debug") then
        set_policy("build.optimization.lto", true)
        add_ldflags("/OPT:REF", "/OPT:ICF")
    end
    add_syslinks("dbghelp", "winhttp", "advapi32", "bcrypt", "diaguids")
    on_load(function(target)
        import("detect.sdks.find_vstudio")
        local installations = find_vstudio()
        local versions = table.keys(installations)
        table.sort(versions, function(a, b) return tonumber(a) > tonumber(b) end)
        for _, version in ipairs(versions) do
            local root = installations[version].vcvarsall_bat
            if root then
                local sdk = path.join(path.directory(root), "../../../DIA SDK")
                if os.isfile(path.join(sdk, "include/dia2.h")) then
                    target:add("includedirs", path.join(sdk, "include"))
                    target:add("linkdirs", path.join(sdk, "lib/amd64"))
                    target:data_set("dia.dll", path.join(sdk, "bin/amd64/msdia140.dll"))
                    return
                end
            end
        end
        raise("DIA SDK not found: install the Visual Studio C++ profiling tools.")
    end)
    after_build(function(target)
        local stage = path.join(target:targetdir(), "zip/SKSE/Plugins")
        os.mkdir(stage)
        local helper = target:dep("CrashLoggerDumpWriter")
        local files = {target:targetfile(), target:symbolfile(), target:data("dia.dll"), helper:targetfile()}
        local distribution = path.join(os.projectdir(), "contrib/Distribution/Plugin" ..
            (is_mode("debug") and "Debug" or "Release"))
        os.mkdir(distribution)
        for _, file in ipairs(files) do
            os.cp(file, stage)
            os.cp(file, distribution)
        end
        for _, directory in ipairs((os.getenv("SkyrimPluginTargets") or ""):split(";", {plain = true})) do
            if #directory > 0 then
                local plugins = path.join(directory, "SKSE/Plugins")
                os.mkdir(plugins)
                for _, file in ipairs(files) do os.cp(file, plugins) end
            end
        end
        import("utils.archive").archive(
            path.absolute(path.join(target:targetdir(), "CrashLogger_" .. target:version() .. ".7z")),
            {"SKSE"}, {curdir = path.join(target:targetdir(), "zip")})
    end)
