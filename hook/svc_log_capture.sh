#!/system/bin/sh
# 在设备端实时保存 tag 为 SvcHook 的 logcat 日志到 /data/local/tmp/svc/svc.txt
# 用法: svc_log_capture.sh start|stop
# logcat 输出经管道逐行落盘，避免 logcat -f 的块缓冲导致文件长时间为空。

OUT=/data/local/tmp/svc/svc.txt

case "$1" in
  start)
    # 先停掉上一次的设备侧 SvcHook 日志写入进程
    pkill -f '^logcat .*SvcHook' 2>/dev/null
    rm -f "$OUT"
    # nohup + 重定向全部脱离 adb shell 会话，adb shell 可以立即返回。
    # 用单个 tee 进程直接拷贝 logcat 输出：Android 的 /system/bin/printf 是
    # 外部命令，逐行 fork 在 seccomp 启动的高日志量下会把 svc.txt 写入拖死；
    # 即使是 read/print 内建循环，吞吐也跟不上启动峰值。tee 能持续跟上并实时落盘。
    nohup sh -c "logcat -v time -s 'SvcHook:*' 2>/dev/null | tee $OUT > /dev/null" > /dev/null 2>&1 </dev/null &
    ;;
  stop)
    pkill -f '^logcat .*SvcHook' 2>/dev/null
    ;;
  *)
    echo "usage: $0 start|stop"
    exit 1
    ;;
esac
