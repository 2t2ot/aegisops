<!-- Sample from our seeded demo app; synthetic data, redacted. -->
### AegisOps proof bundle — IDOR confirmed on seeded demo app we wrote (sample, synthetic data)
Bundle sha256: `5432931d2bec54001db94013fa2ee5767d37c957fecccc598c80c495829b44e1`

- **control**: GET http://127.0.0.1/orders/1001 -> 200
- **attack**: GET http://127.0.0.1/orders/1001 -> 200
- **after**: GET http://127.0.0.1/orders/1001 -> 403

```diff
- const order = await Order.findById(req.params.id);
+ const order = await Order.findOne({_id: req.params.id, ownerId: req.user.id});
```
