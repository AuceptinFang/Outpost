import {
  Button,
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
  Table,
  TableRow,
  TableBody,
  TableHead,
  TableHeader,
  TableCell,
} from "@lexmount.com/abyss-ui";
import { type ReactNode, useState } from "react";
import { type Snapshot } from "./api";
import { useText } from "./i18n";

export function useUser(data: Snapshot) {
  const { t } = useText();
  const names = new Map(
    data.users.map((u) => [u.id, u.local ? t("operator") : u.subject]),
  );
  return (id: number) => names.get(id) ?? "#" + id;
}

export function Records<T extends { id: number }>({
  items,
  head,
  row,
  empty,
  limit = 10,
}: {
  items: T[];
  head: string[];
  row: (item: T) => ReactNode;
  empty: ReactNode;
  limit?: number;
}) {
  const { t } = useText();
  const [requested, setPage] = useState(0);
  const count = Math.ceil(items.length / limit);
  const page = Math.min(requested, Math.max(0, count - 1));
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            {head.map((label, i) => (
              <TableHead key={i}>{label}</TableHead>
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
                className="text-center text-muted-foreground py-10 whitespace-normal"
                colSpan={head.length}
              >
                {empty}
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
      {count > 1 && (
        <div className="flex justify-end items-center gap-3 mt-4 text-sm">
          <Button
            variant="outline"
            size="sm"
            disabled={!page}
            onClick={() => setPage(page - 1)}
          >
            {t("prev")}
          </Button>
          {page + 1} / {count}
          <Button
            variant="outline"
            size="sm"
            disabled={page + 1 >= count}
            onClick={() => setPage(page + 1)}
          >
            {t("next")}
          </Button>
        </div>
      )}
    </>
  );
}

export function Confirm({
  title,
  description,
  close,
  confirm,
  pending,
  failure,
}: {
  title: string;
  description: string;
  close: () => void;
  confirm: () => void;
  pending: boolean;
  failure: unknown;
}) {
  const { t, error } = useText();
  return (
    <Dialog
      open
      onOpenChange={(v) => {
        if (!v && !pending) close();
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {failure != null && (
          <p className="notice" role="alert">
            {error(failure)}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" disabled={pending} onClick={close}>
            {t("cancel")}
          </Button>
          <Button disabled={pending} onClick={confirm}>
            {t("confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
