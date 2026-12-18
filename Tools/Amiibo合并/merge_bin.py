# merge_bin.py
from pathlib import Path
import sys


def merge_bin_files(files, output_bin="all.bin", output_txt="allname.txt", ansi_encoding="gbk"):
    out_bin = Path(output_bin)
    out_txt = Path(output_txt)

    # 确保输出目录存在
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    out_txt.parent.mkdir(parents=True, exist_ok=True)

    valid_files = []
    for f in files:
        p = Path(f)

        if not p.is_file():
            print(f"跳过不存在或不是文件的路径: {p}")
            continue

        # 防止把输出文件 all.bin 自己合并进去
        if p.absolute() == out_bin.absolute():
            continue

        valid_files.append(p)

    # 以二进制方式合并 bin，并以 ANSI 编码写 allname.txt
    with out_bin.open("wb") as fb, out_txt.open("wb") as ft:
        for p in valid_files:
            # 直接追加 bin 内容，中间不加任何分隔
            with p.open("rb") as fin:
                while True:
                    chunk = fin.read(1024 * 1024)  # 每次读 1MB，避免大文件占内存
                    if not chunk:
                        break
                    fb.write(chunk)

            # 文件名去掉 .bin 后缀
            name_without_ext = p.stem

            # ANSI（中文 Windows 下一般为 GBK）编码
            try:
                data = name_without_ext.encode(ansi_encoding)
            except UnicodeEncodeError:
                # 如果文件名含有 ANSI 无法表示的字符，则做替换处理，避免程序中断
                print(f"警告：文件名 '{name_without_ext}' 无法用 {ansi_encoding} 编码，已替换无法表示的字符。")
                data = name_without_ext.encode(ansi_encoding, errors="replace")

            # 每个文件名后使用 \r\n 换行
            ft.write(data + b"\r\n")

    print(f"合并完成，共 {len(valid_files)} 个 bin 文件。")
    print(f"输出文件: {out_bin}")
    print(f"文件名列表: {out_txt}（编码: {ansi_encoding}）")


def main():
    if len(sys.argv) > 1:
        # 用法：python merge_bin.py a.bin b.bin c.bin
        # 按命令行传入的顺序合并
        files = sys.argv[1:]
    else:
        # 默认：合并当前目录下所有 .bin 文件，按文件名排序，排除 all.bin
        current_dir = Path(".")
        files = sorted(
            [
                p for p in current_dir.iterdir()
                if p.is_file()
                and p.suffix.lower() == ".bin"
                and p.name.lower() != "all.bin"
            ],
            key=lambda p: p.name.lower()
        )

    merge_bin_files(files)


if __name__ == "__main__":
    main()