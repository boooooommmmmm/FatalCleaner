using CleanSweep.App.ViewModels;

namespace CleanSweep.App.Tests;

/// <summary>文件粉碎列表的行：失败原因显示在悬停提示里，赋值后必须通知绑定。</summary>
public sealed class ShredRowTests
{
    [Fact]
    public void Row_notifies_when_the_result_changes()
    {
        var row = new ShredFileRow(@"C:\x\file.bin");
        string? changed = null;
        row.PropertyChanged += (_, e) => changed = e.PropertyName;

        row.Result = "失败原因";

        Assert.Equal(nameof(ShredFileRow.Result), changed);
    }
}
