import { type ReactNode, useState } from "react";
import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@lexmount.com/abyss-ui";
import { type Account, type Snapshot, message } from "./api";

export function accountName(
  u: { local?: boolean; username?: string | null; subject: string },
  legacyName: string,
) {
  return u.local ? legacyName : u.username || u.subject;
}

export function accountHint(u: Account | undefined, fallback: string) {
  if (!u || u.local || !u.username) return fallback;
  return `${u.username} (${u.subject})`;
}

export function useUser(data: Snapshot) {
  const legacyName = data.viewer.local ? "本机管理员" : "历史账号";
  const names = new Map(
    data.users.map((u) => [u.id, accountName(u, legacyName)]),
  );
  return (id: number) => names.get(id) ?? "#" + id;
}

export function Hint({ children, id }: { children: ReactNode; id?: string }) {
  return (
    <span id={id} className="text-muted-foreground text-xs font-normal">
      {children}
    </span>
  );
}

export type Column = { label: string; className?: string };

export function Records<T extends { id: number }>({
  items,
  head,
  row,
  empty,
  limit = 12,
}: {
  items: T[];
  head: Column[];
  row: (item: T) => ReactNode;
  empty: ReactNode;
  limit?: number;
}) {
  const [requested, setPage] = useState(0);
  const count = Math.ceil(items.length / limit);
  const page = Math.min(requested, Math.max(0, count - 1));
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            {head.map((h) => (
              <TableHead key={h.label} className={h.className}>
                {h.label}
              </TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.slice(page * limit, (page + 1) * limit).map((item) => (
            <TableRow key={item.id}>{row(item)}</TableRow>
          ))}
          {!items.length && (
            <TableRow className="hover:bg-transparent">
              <TableCell
                className="text-muted-foreground py-12 text-center whitespace-normal"
                colSpan={head.length}
              >
                {empty}
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
      {count > 1 && (
        <div className="mt-4 flex items-center justify-end gap-3 text-sm">
          <Button
            variant="outline"
            size="sm"
            disabled={!page}
            onClick={() => setPage(page - 1)}
          >
            上一页
          </Button>
          <span className="text-muted-foreground tabular-nums">
            {page + 1} / {count}
          </span>
          <Button
            variant="outline"
            size="sm"
            disabled={page + 1 >= count}
            onClick={() => setPage(page + 1)}
          >
            下一页
          </Button>
        </div>
      )}
    </>
  );
}

/** An always-open dialog; the caller unmounts it to close. */
export function Modal({
  title,
  description,
  close,
  busy = false,
  children,
}: {
  title: ReactNode;
  description?: string;
  close: () => void;
  busy?: boolean;
  children: ReactNode;
}) {
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !busy) close();
      }}
    >
      <DialogContent
        showCloseButton={false}
        className="max-h-[90dvh] overflow-y-auto"
        {...(description ? {} : { "aria-describedby": undefined })}
      >
        <DialogHeader className="text-left">
          <DialogTitle className="flex items-center gap-3">{title}</DialogTitle>
          {description && <DialogDescription>{description}</DialogDescription>}
        </DialogHeader>
        {children}
      </DialogContent>
    </Dialog>
  );
}

export function Failure({ error }: { error: unknown }) {
  return error ? (
    <p className="notice" role="alert">
      {message(error)}
    </p>
  ) : null;
}

export function Confirm({
  title,
  description,
  action,
  close,
  confirm,
  pending,
  failure,
}: {
  title: string;
  description?: string;
  action: string;
  close: () => void;
  confirm: () => void;
  pending: boolean;
  failure: unknown;
}) {
  return (
    <Modal title={title} description={description} close={close} busy={pending}>
      <Failure error={failure} />
      <DialogFooter>
        <Button variant="outline" disabled={pending} onClick={close}>
          取消
        </Button>
        <Button variant="destructive" disabled={pending} onClick={confirm}>
          {action}
        </Button>
      </DialogFooter>
    </Modal>
  );
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 gap-y-2.5 text-sm">
      {rows.map(([name, value], i) => (
        <div className="contents" key={i}>
          <dt className="text-muted-foreground">{name}</dt>
          <dd className="break-all whitespace-pre-wrap">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
