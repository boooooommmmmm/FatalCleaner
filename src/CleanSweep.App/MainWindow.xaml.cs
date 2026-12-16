using System.Windows;
using CleanSweep.App.Services;

namespace CleanSweep.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Closing += (_, e) =>
        {
            if (DataContext is not ViewModels.ShellViewModel shell) return;
            if (shell.Home.IsBusy)
            {
                shell.Home.OptimizeCancelCommand.Execute(null);
                shell.Home.Detail = "正在停止优化并保存已处理结果，请稍后再关闭窗口。";
                e.Cancel = true;
                return;
            }
            // 其他页面正在执行任务：退出会把后台操作截断（已移入隔离区的文件下次启动后仍可恢复），先问一句
            if (UpdateInstallGuard.BlockReason(shell.Items) is { } reason
                && MessageBox.Show($"{reason}。\n\n现在退出会中断正在进行的操作；已移入隔离区的文件仍可在下次启动后恢复。确定退出？",
                    "FatalCleaner", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK)
                e.Cancel = true;
        };
    }
}
