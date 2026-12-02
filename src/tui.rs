use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, Paragraph},
    Terminal,
};
use std::io::stdout;
use std::time::Duration;
use tokio::time::sleep;

pub async fn run_tui() -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = stdout();
    crossterm::execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run_ui_loop(&mut terminal).await;

    disable_raw_mode()?;
    crossterm::execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

async fn run_ui_loop(terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>) -> Result<()> {
    let mut threats: Vec<String> = Vec::new();
    let mut selected = 0;

    loop {
        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(10),
                    Constraint::Length(3),
                ])
                .split(f.size());

            // Header
            let title = Paragraph::new("AI Firewall - Live Monitor")
                .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .block(Block::default().borders(Borders::ALL));
            f.render_widget(title, chunks[0]);

            // Threat list
            let items: Vec<ListItem> = threats
                .iter()
                .map(|t| ListItem::new(t.as_str()))
                .collect();
            let list = List::new(items)
                .block(Block::default().borders(Borders::ALL).title("Recent Threats"));
            f.render_widget(list, chunks[1]);

            // Footer
            let help = Paragraph::new("Press 'q' to quit | 'r' to refresh")
                .style(Style::default().fg(Color::Gray));
            f.render_widget(help, chunks[2]);
        })?;

        // Handle input with timeout
        if event::poll(Duration::from_millis(500))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Char('r') => {
                            // Refresh threats (placeholder)
                            threats.push(format!("Simulated threat at {:?}", std::time::SystemTime::now()));
                            if threats.len() > 20 {
                                threats.remove(0);
                            }
                        }
                        KeyCode::Up => {
                            if selected > 0 {
                                selected -= 1;
                            }
                        }
                        KeyCode::Down => {
                            if selected < threats.len().saturating_sub(1) {
                                selected += 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        sleep(Duration::from_millis(100)).await;
    }

    Ok(())
}
