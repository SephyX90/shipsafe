type TicketRow = {
  id: string;
  subject: string;
  status: string;
  priority: string;
  requesterEmail: string;
  createdAt: Date;
  assignee: { name: string | null } | null;
};

export function TicketTable({ tickets }: { tickets: TicketRow[] }) {
  if (tickets.length === 0) {
    return <p>No open tickets. Nice work.</p>;
  }

  return (
    <table>
      <thead>
        <tr>
          <th>Subject</th>
          <th>Requester</th>
          <th>Status</th>
          <th>Priority</th>
          <th>Assignee</th>
          <th>Opened</th>
        </tr>
      </thead>
      <tbody>
        {tickets.map((t) => (
          <tr key={t.id}>
            <td>{t.subject}</td>
            <td>{t.requesterEmail}</td>
            <td>
              <span className="badge">{t.status.toLowerCase()}</span>
            </td>
            <td>{t.priority.toLowerCase()}</td>
            <td>{t.assignee?.name ?? "Unassigned"}</td>
            <td>{t.createdAt.toLocaleDateString()}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
