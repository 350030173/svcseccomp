#!/system/bin/sh
# 设置应用的 wrap 属性，同时预加载监控库并传入字符串参数开关。
# 用法: svc_set_wrap.sh <包名> <库路径> <LOG_STRINGS:0|1>
# 属性值会被 Android 当作 shell 前缀执行，空格分隔多个环境变量赋值。
pkg="$1"
lib="$2"
log_strings="$3"
if [ -z "$pkg" ] || [ -z "$lib" ]; then
  echo "usage: $0 <package> <libpath> [log_strings:0|1]" >&2
  exit 2
fi
case "$log_strings" in
  0|1) ;;
  *) log_strings=1 ;;
esac
setprop "wrap.$pkg" "LD_PRELOAD=$lib SVCHOOK_LOG_STRINGS=$log_strings"
