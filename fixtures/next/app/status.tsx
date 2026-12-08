export default function Status() {
  const secret = process.env.NEXT_PUBLIC_STRIPE_SECRET;
  const url = process.env.NEXT_PUBLIC_API_URL;

  return (
    <div>
      <span>{url}</span>
      <span>{secret}</span>
    </div>
  );
}
