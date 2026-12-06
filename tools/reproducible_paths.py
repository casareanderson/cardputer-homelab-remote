"""Keep the builder's private absolute paths out of firmware/debug objects."""
from SCons.Script import Import

Import("env")
env.Append(CCFLAGS=[
    "-ffile-prefix-map=" + env.subst("$PROJECT_DIR") + "=/src",
    "-ffile-prefix-map=" + env.subst("$PROJECT_CORE_DIR") + "=/platformio",
])
