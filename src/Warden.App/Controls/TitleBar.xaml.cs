using System.Windows;
using System.Windows.Controls;

namespace Warden.App.Controls;

/// <summary>Custom title bar: shield, title, optional subtitle, an "Extra" slot (chips, buttons), minimize and close.</summary>
public partial class TitleBar : UserControl
{
    public static readonly DependencyProperty TitleProperty =
        DependencyProperty.Register(nameof(Title), typeof(string), typeof(TitleBar), new PropertyMetadata("Warden"));
    public static readonly DependencyProperty SubtitleProperty =
        DependencyProperty.Register(nameof(Subtitle), typeof(string), typeof(TitleBar), new PropertyMetadata(string.Empty));
    public static readonly DependencyProperty ExtraProperty =
        DependencyProperty.Register(nameof(Extra), typeof(object), typeof(TitleBar), new PropertyMetadata(null));
    public static readonly DependencyProperty ShowMinimizeProperty =
        DependencyProperty.Register(nameof(ShowMinimize), typeof(bool), typeof(TitleBar), new PropertyMetadata(true, OnShowMinimizeChanged));

    public string Title { get => (string)GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string Subtitle { get => (string)GetValue(SubtitleProperty); set => SetValue(SubtitleProperty, value); }
    public object? Extra { get => GetValue(ExtraProperty); set => SetValue(ExtraProperty, value); }
    public bool ShowMinimize { get => (bool)GetValue(ShowMinimizeProperty); set => SetValue(ShowMinimizeProperty, value); }

    public TitleBar()
    {
        InitializeComponent();
    }

    private static void OnShowMinimizeChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
        => ((TitleBar)d).MinButton.Visibility = (bool)e.NewValue ? Visibility.Visible : Visibility.Collapsed;

    private void Min_Click(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is { } w) w.WindowState = WindowState.Minimized;
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Window.GetWindow(this)?.Close();
}
